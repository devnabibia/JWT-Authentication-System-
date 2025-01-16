package main

import (
 "net/http"
 "time"

 "github.com/dgrijalva/jwt-go"
 "github.com/gin-gonic/gin"
)

// Secret keys for signing tokens
const secretKey = "my_secret_key"
const refreshSecretKey = "my_refresh_secret_key"

func main() {
 r := gin.Default()

 // Route for generating tokens
 r.POST("/login", handleLogin)

 // Route for refreshing tokens
 r.POST("/refresh", handleRefresh)

 // Middleware to check JWT on every request
 r.Use(authMiddleware())

 // Protected routes
 r.GET("/api/general", handleGeneralResource)
 r.GET("/api/admin", adminMiddleware(), handleAdminResource)

 r.Run(":8080")
}