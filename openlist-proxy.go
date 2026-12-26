package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ====== 在这里直接填写你的配置（无需环境变量和启动参数）======
const (
	defaultPort        = 5243                      // 代理监听端口
	defaultAddress     = "https://oss.070227.xyz"  // OpenList 地址，末尾不要带 /
	defaultToken       = "填入你的OpenList管理员Token"
	defaultJwtSecret   = "填入与OpenList-Worker完全一致的JWT_SECRET"
	defaultDisableSign = false                     // 保持 false 以开启签名校验
)
// ================================================================

type Link struct {
	Url    string      `json:"url"`
	Header http.Header `json:"header"`
}

type LinkResp struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    Link   `json:"data"`
}

var (
	port              int
	https             bool
	help              bool
	showVersion       bool
	disableSign       bool
	certFile, keyFile string
	address, token    string
	jwtSecret         string
	version           string = "dev"
)

func init() {
	flag.IntVar(&port, "port", defaultPort, "the proxy port.")
	flag.BoolVar(&https, "https", false, "use https protocol.")
	flag.BoolVar(&help, "help", false, "show help")
	flag.BoolVar(&showVersion, "version", false, "show version and exit")
	flag.BoolVar(&disableSign, "disable-sign", defaultDisableSign, "disable signature verification")
	flag.StringVar(&certFile, "cert", "server.crt", "cert file")
	flag.StringVar(&keyFile, "key", "server.key", "key file")
	flag.StringVar(&address, "address", defaultAddress, "openlist address")
	flag.StringVar(&token, "token", defaultToken, "openlist token")
	flag.StringVar(&jwtSecret, "jwt-secret", defaultJwtSecret, "jwt secret matching OpenList-Worker")
	flag.Parse()

	address = strings.TrimRight(address, "/")
}

// 校验 OpenList-Worker 签名格式: <expires>.<hex(hmac_sha256(path:expires, jwtSecret))>
func verifyWorkerSign(filePath, signStr, secret string) error {
	if secret == "" {
		return errors.New("JWT_SECRET missing")
	}
	if signStr == "" {
		return errors.New("sign missing")
	}
	dot := strings.LastIndex(signStr, ".")
	if dot <= 0 {
		return errors.New("expire missing")
	}
	expire, err := strconv.ParseInt(signStr[:dot], 10, 64)
	if err != nil {
		return errors.New("expire invalid")
	}
	sigHex := signStr[dot+1:]

	// expire == 0 表示永不过期
	if expire != 0 && expire <= time.Now().Unix() {
		return errors.New("expire expired")
	}

	payload := fmt.Sprintf("%s:%d", filePath, expire)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	expectHex := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(sigHex), []byte(expectHex)) {
		return errors.New("sign mismatch")
	}
	return nil
}

var HttpClient = &http.Client{}

type Json map[string]interface{}

type Result struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
}

func errorResponse(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("content-type", "application/json;charset=UTF-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	res, _ := json.Marshal(Result{Code: code, Msg: msg})
	w.WriteHeader(code)
	_, _ = w.Write(res)
}

func downHandle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", r.Header.Get("Access-Control-Request-Headers"))
		w.Header().Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	filePath := r.URL.Path

	// 校验 OpenList-Worker 下载签名
	if !disableSign {
		signStr := r.URL.Query().Get("sign")
		if err := verifyWorkerSign(filePath, signStr, jwtSecret); err != nil {
			errorResponse(w, http.StatusUnauthorized, err.Error())
			return
		}
	}

	data := Json{
		"path": filePath,
	}
	dataByte, _ := json.Marshal(data)
	req, err := http.NewRequest("POST", fmt.Sprintf("%s/api/fs/link", address), bytes.NewBuffer(dataByte))
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", token)
	res, err := HttpClient.Do(req)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer func() {
		_ = res.Body.Close()
	}()
	dataByte, err = io.ReadAll(res.Body)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	var resp LinkResp
	err = json.Unmarshal(dataByte, &resp)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if resp.Code != 200 {
		errorResponse(w, resp.Code, resp.Message)
		return
	}
	if !strings.HasPrefix(resp.Data.Url, "http") {
		resp.Data.Url = "http:" + resp.Data.Url
	}
	fmt.Println("proxy:", resp.Data.Url)

	req2, err := http.NewRequest(r.Method, resp.Data.Url, nil)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	maps.Copy(req2.Header, r.Header)
	maps.Copy(req2.Header, resp.Data.Header)
	// 移除原请求的 Host，避免向上游 Google 等发请求时 Host 冲突
	req2.Host = ""
	req2.Header.Del("Host")

	res2, err := HttpClient.Do(req2)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer func() {
		_ = res2.Body.Close()
	}()
	res2.Header.Del("Access-Control-Allow-Origin")
	res2.Header.Del("set-cookie")
	res2.Header.Del("Alt-Svc")
	maps.Copy(w.Header(), res2.Header)
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
	w.Header().Add("Access-Control-Allow-Headers", "range")
	w.WriteHeader(res2.StatusCode)
	_, _ = io.Copy(w, res2.Body)
}

func main() {
	if help {
		flag.Usage()
		return
	}

	if showVersion {
		fmt.Println("Version:", version)
		return
	}

	fmt.Printf("OpenList-Proxy - %s\n", version)
	addr := fmt.Sprintf(":%d", port)
	fmt.Printf("listen and serve: %s\n", addr)

	srv := http.Server{
		Addr:    addr,
		Handler: http.HandlerFunc(downHandle),
	}

	if !https {
		if err := srv.ListenAndServe(); err != nil {
			fmt.Printf("failed to start: %s\n", err.Error())
		}
	} else {
		if err := srv.ListenAndServeTLS(certFile, keyFile); err != nil {
			fmt.Printf("failed to start: %s\n", err.Error())
		}
	}
}
