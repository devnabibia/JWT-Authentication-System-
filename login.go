func handleLogin(c *gin.Context) {
	username := c.PostForm("username")
	password := c.PostForm("password")
   
	// Example user authentication logic
	var role string
	if username == "admin" && password == "password" {
	 role = "admin"
	} else if username == "user" && password == "password" {
	 role = "user"
	} else {
	 c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
	 return
	}
   
	// Create the access token (expires in 15 minutes)
	accessToken := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
	 "username": username,
	 "role":     role,
	 "exp":      time.Now().Add(time.Minute * 15).Unix(),
	})

	accessTokenString, err := accessToken.SignedString([]byte(secretKey))
 if err != nil {
  c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate access token"})
  return
 }

 // Create the refresh token (expires in 7 days)
 refreshToken := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
  "username": username,
  "exp":      time.Now().Add(time.Hour * 24 * 7).Unix(),
 })

 refreshTokenString, err := refreshToken.SignedString([]byte(refreshSecretKey))
 if err != nil {
  c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate refresh token"})
  return
 }

 c.JSON(http.StatusOK, gin.H{
  "access_token":  accessTokenString,
  "refresh_token": refreshTokenString,
 })
}