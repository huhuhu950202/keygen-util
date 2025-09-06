package util

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"time"
)

// 支持的时间戳格式
const (
	TimestampFormatISO8601 = "2006-01-02T15:04:05.000Z"
	TimestampFormatMillis  = "20060102150405000"
)

// 支持的HTTP方法
var validHTTPMethods = map[string]bool{
	"GET":    true,
	"POST":   true,
	"PUT":    true,
	"DELETE": true,
	"PATCH":  true,
}

// Algorithm 加密算法枚举
type Algorithm string

const (
	HmacSHA256 Algorithm = "HmacSHA256"
	HmacSHA512 Algorithm = "HmacSHA512"
)

// GenerateSignature 生成请求签名（使用默认算法HmacSHA256和ISO8601时间戳）
func GenerateSignature(method, requestPath, body, secretKey string) (string, error) {
	return GenerateSignatureWithAlgorithm(method, requestPath, body, secretKey, HmacSHA256)
}

// GenerateSignatureWithAlgorithm 生成请求签名（指定算法，使用默认ISO8601时间戳）
func GenerateSignatureWithAlgorithm(method, requestPath, body, secretKey string, algorithm Algorithm) (string, error) {
	timestamp := GetCurrentTimestamp(TimestampFormatISO8601)
	return GenerateSignatureWithTimestamp(timestamp, method, requestPath, body, secretKey, algorithm)
}

// GenerateSignatureWithTimestamp 使用指定时间戳生成请求签名（指定算法）
func GenerateSignatureWithTimestamp(timestamp, method, requestPath, body, secretKey string, algorithm Algorithm) (string, error) {
	// 参数验证
	if err := validateParameters(timestamp, method, requestPath, secretKey, algorithm); err != nil {
		return "", err
	}

	// 处理body
	processedBody := processBody(method, body)

	// 构建预哈希字符串
	preHash := fmt.Sprintf("%s\n%s\n%s\n%s", timestamp, method, requestPath, processedBody)

	// 调试日志
	log.Printf("生成签名的预哈希字符串: %s", preHash)

	// 生成签名
	return sign(preHash, secretKey, algorithm)
}

// GetCurrentTimestamp 获取当前UTC时间戳（指定格式）
func GetCurrentTimestamp(format string) string {
	return time.Now().UTC().Format(format)
}

// GetCurrentTimestampISO8601 获取当前UTC时间戳（默认ISO8601格式）
func GetCurrentTimestampISO8601() string {
	return GetCurrentTimestamp(TimestampFormatISO8601)
}

// 处理body参数
func processBody(method, body string) string {
	if method == "GET" {
		return ""
	}
	if body == "" {
		return ""
	}
	return body
}

// 参数验证
func validateParameters(timestamp, method, requestPath, secretKey string, algorithm Algorithm) error {
	if timestamp == "" {
		return errors.New("时间戳不能为空")
	}

	if method == "" {
		return errors.New("请求方法不能为空")
	}
	upperMethod := method
	if !validHTTPMethods[upperMethod] {
		return fmt.Errorf("不支持的请求方法: %s，支持的方法包括: GET, POST, PUT, DELETE, PATCH", method)
	}

	if requestPath == "" {
		return errors.New("请求路径不能为空")
	}
	if requestPath[0] != '/' {
		return fmt.Errorf("请求路径必须以/开头: %s", requestPath)
	}

	if secretKey == "" {
		return errors.New("秘钥不能为空")
	}

	if algorithm == "" {
		return errors.New("加密算法不能为空")
	}
	if algorithm != HmacSHA256 && algorithm != HmacSHA512 {
		return fmt.Errorf("不支持的加密算法: %s", algorithm)
	}

	return nil
}

// 生成签名的核心方法
func sign(preHash, secretKey string, algorithm Algorithm) (string, error) {
	var hash []byte

	switch algorithm {
	case HmacSHA256:
		mac := hmac.New(sha256.New, []byte(secretKey))
		_, err := mac.Write([]byte(preHash))
		if err != nil {
			return "", fmt.Errorf("生成HmacSHA256签名失败: %v", err)
		}
		hash = mac.Sum(nil)
	case HmacSHA512:
		mac := hmac.New(sha512.New, []byte(secretKey))
		_, err := mac.Write([]byte(preHash))
		if err != nil {
			return "", fmt.Errorf("生成HmacSHA512签名失败: %v", err)
		}
		hash = mac.Sum(nil)
	default:
		return "", fmt.Errorf("不支持的加密算法: %s", algorithm)
	}

	return base64.StdEncoding.EncodeToString(hash), nil
}

// IsValidTimestamp 验证时间戳格式是否有效
func IsValidTimestamp(timestamp, format string) bool {
	_, err := time.ParseInLocation(format, timestamp, time.UTC)
	return err == nil
}
