func handleRefresh(c *gin.Context) {
	refreshTokenString := c.PostForm("refresh_token")
   
	// Parse and verify the refresh token
	refreshToken, err := jwt.Parse(refreshTokenString, func(token *jwt.Token) (interface{}, error) {
	 if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
	  return nil, http.ErrAbortHandler
	 }
	 return []byte(refreshSecretKey), nil
	})
   
	if err != nil || !refreshToken.Valid {
	 c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid refresh token"})
	 return
	}
   
	// Generate a new access token if refresh token is valid
	if claims, ok := refreshToken.Claims.(jwt.MapClaims); ok && refreshToken.Valid {
	 username := claims["username"].(string)
   
	 newAccessToken := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
	  "username": username,
	  "exp":      time.Now().Add(time.Minute * 15).Unix(),
	 })
   
	 newAccessTokenString, err := newAccessToken.SignedString([]byte(secretKey))
	 if err != nil {
	  c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate new access token"})
	  return
	 }
	 c.JSON(http.StatusOK, gin.H{
		"access_token": newAccessTokenString,
	   })
	  } else {
	   c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid refresh token"})
	  }
	 }