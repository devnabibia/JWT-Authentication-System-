func adminMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
	 claims := c.MustGet("claims").(jwt.MapClaims)
	 role := claims["role"].(string)
   
	 if role != "admin" {
	  c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden"})
	  c.Abort()
	  return
	 }
   
	 c.Next()
	}
   }