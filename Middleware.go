func authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
	 tokenString := c.GetHeader("Authorization")
   
	 // Parse the access token
	 token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
	  if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
	   return nil, http.ErrAbortHandler
	  }
	  return []byte(secretKey), nil
	 })
   
	 // Check if token is valid
	 if err != nil || !token.Valid {
	  c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
	  c.Abort()
	  return
	 }
   
	 // Set claims in the context
	 if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
	  c.Set("claims", claims)
	 } else {
	  c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
	  c.Abort()
   return
  }

  c.Next()
 }
}