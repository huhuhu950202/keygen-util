# keygen-util

> Go 语言密钥签名生成工具包

## 简介

`keygen-util` 提供了基于 HMAC 的签名算法，支持 HmacSHA256 和 HmacSHA512。适用于 API 请求签名等场景，支持常用时间戳格式和 HTTP 方法校验。

## 安装

```bash
go get github.com/boen/keygen-util
```

## 用法示例

```go
package main

import (
    "fmt"
    "github.com/boen/keygen-util/util"
)

func main() {
    method := "POST"
    path := "/api/v1/resource"
    body := "{\"name\":\"test\"}"
    secret := "your-secret-key"

    // 默认算法（HmacSHA256）
    sig, err := util.GenerateSignature(method, path, body, secret)
    if err != nil {
        panic(err)
    }
    fmt.Println("Signature:", sig)

    // 指定算法
    sig2, err := util.GenerateSignatureWithAlgorithm(method, path, body, secret, util.HmacSHA512)
    if err != nil {
        panic(err)
    }
    fmt.Println("Signature with SHA512:", sig2)
}
```

## 主要接口

- `GenerateSignature(method, requestPath, body, secretKey string) (string, error)`  
  生成签名（默认 HmacSHA256 和 ISO8601 时间戳）

- `GenerateSignatureWithAlgorithm(method, requestPath, body, secretKey string, algorithm Algorithm) (string, error)`  
  生成签名（可指定算法）

- `GenerateSignatureWithTimestamp(timestamp, method, requestPath, body, secretKey string, algorithm Algorithm) (string, error)`  
  生成签名（可指定算法和时间戳）

- `GetCurrentTimestamp(format string) string`  
  获取当前 UTC 时间戳

- 更多见代码注释

## 支持的加密算法

- HmacSHA256
- HmacSHA512

## 支持的时间戳格式

- ISO8601 (`2006-01-02T15:04:05.000Z`)
- 毫秒格式 (`20060102150405000`)

## 支持的 HTTP 方法

- GET
- POST
- PUT
- DELETE
- PATCH

## License

MIT