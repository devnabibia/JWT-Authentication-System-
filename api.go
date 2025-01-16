func handleGeneralResource(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
	 "message": "General resource accessed successfully",
	})
   }
   
   func handleAdminResource(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
	 "message": "Admin resource accessed successfully",
	})
   }