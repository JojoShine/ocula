package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
)

// The service reports these codes through Windows SCM, never raw responses or tokens.
const (
	verifyTLS uint32 = 1001 + iota
	verifyTimeout
	verifyUnauthorized
	verifyForbidden
	verifyPath
	verifyHTTP
	verifyReceipt
	verifyNetwork
)

func verificationCode(err error) uint32 {
	if err == nil {
		return 0
	}
	var status responseError
	var cert *tls.CertificateVerificationError
	var network net.Error
	switch {
	case errors.As(err, &cert):
		return verifyTLS
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout():
		return verifyTimeout
	case errors.As(err, &status):
		switch status.status {
		case http.StatusUnauthorized:
			return verifyUnauthorized
		case http.StatusForbidden:
			return verifyForbidden
		case http.StatusNotFound:
			return verifyPath
		}
		return verifyHTTP
	case errors.Is(err, errInvalidReceipt) || errors.Is(err, errNoPolicy):
		return verifyReceipt
	default:
		return verifyNetwork
	}
}

var verificationMessages = map[uint32]string{
	verifyTLS:          "证书验证失败。请核对控制台地址、证书和本机时间。",
	verifyTimeout:      "心跳请求超时。请检查到控制台的网络和防火墙。",
	verifyUnauthorized: "控制台拒绝了 Token（HTTP 401）。请检查是否已吊销或填写错误。",
	verifyForbidden:    "控制台拒绝访问（HTTP 403）。请核对端口、访问权限和统一探针 Token。",
	verifyPath:         "心跳地址不存在（HTTP 404）。请检查控制台部署子路径。",
	verifyHTTP:         "心跳请求未获成功响应。请检查控制台服务或代理配置。",
	verifyReceipt:      "未收到有效的 Ocula 心跳回执和采集策略。请检查控制台地址和版本。",
	verifyNetwork:      "无法连接控制台。请检查域名、端口和网络。",
}
