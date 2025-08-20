package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

var (
	db     *gorm.DB
	jwtKey = []byte("Secret_key")
	port   = os.Getenv("PORT")
)

type User struct {
	gorm.Model
	Username  string
	Password  string
	Role      string
	IsBlocked bool
}

type City struct {
	gorm.Model
	Name   string
	Region string
	Lat    float64
	Lon    float64
}

type JWTClaim struct {
	Id   uint   `json:"id"`
	Role string `json:"role"`
	jwt.RegisteredClaims
}

func init() {
	if port == "" {
		port = "8080"
	}
	var err error
	db, err = gorm.Open(sqlite.Open("app.db"), &gorm.Config{})
	if err != nil {
		panic(fmt.Sprintf("Ошибка подключения к БД: %v", err)) // Исправлено: добавлено сообщение об ошибке для диагностики
	}
	db.AutoMigrate(&User{}, &City{})

	if db.Migrator().HasTable(&City{}) && db.Find(&City{}).RowsAffected == 0 {
		cities := []City{
			{Name: "Moscow", Region: "Moscow city", Lat: 55.7558, Lon: 37.6173},
			{Name: "Zlatoust", Region: "Chelyabinsk", Lat: 55.1711, Lon: 59.6508},
			{Name: "Chelyabinsk", Region: "Chelyabinsk", Lat: 55.1544, Lon: 61.4297},
			{Name: "Miass", Region: "Chelyabinsk", Lat: 55.045, Lon: 60.1083},
		}
		if err := db.Create(&cities).Error; err != nil { // Добавлено: проверка ошибки для диагностики
			panic(fmt.Sprintf("Ошибка создания начальных городов: %v", err))
		}
	}
	var admin User
	if db.Where("username = ?", "admin").First(&admin).Error != nil {
		hashed, err := bcrypt.GenerateFromPassword([]byte("admin"), bcrypt.DefaultCost)
		if err != nil {
			panic(fmt.Sprintf("Ошибка хэширования пароля админа: %v", err))
		}
		if err := db.Create(&User{Username: "admin", Password: string(hashed), Role: "Admin"}).Error; err != nil {
			panic(fmt.Sprintf("Ошибка создания админа: %v", err))
		}
	}
}

func main() {
	r := gin.Default()

	r.POST("/register", register)
	r.POST("/login", login)

	adminGroup := r.Group("/admin")
	adminGroup.Use(JWTAuth(), RequireRole("Admin"))
	{
		adminGroup.POST("/block/:user_id", blockUser)
	}

	weatherGroup := r.Group("/weather")
	weatherGroup.Use(JWTAuth(), RequireRole("User", "Moderator", "Admin"))
	{
		weatherGroup.GET("/average-temp", getAverageTemp)
		weatherGroup.GET("/forecast/:city_id", getForecast) //Прогноз по сити айди
	}

	r.Run(":" + port)
}

func register(c *gin.Context) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}

	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()}) // ПАРСИНГ JSON
		return
	}

	hashed, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Ошибка хэширования пароля"})
		return
	}

	user := User{Username: input.Username, Password: string(hashed), Role: "User"}

	if err := db.Create(&user).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Ошибка создания пользователя"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Пользователь зарегестрирован"})
}

func login(c *gin.Context) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}

	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()}) //ПАРсим JSON из запроса
		return
	}

	var user User

	if err := db.Where("username = ?", input.Username).First(&user).Error; err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Нет пользователя с таким именем"})
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(input.Password)); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Ошибка авторизации(пароль введен неверно)"})
		return
	}

	if user.IsBlocked {
		c.JSON(http.StatusForbidden, gin.H{"error": "Пользователь заблокирован"})
		return
	}

	expirationTime := time.Now().Add(24 * time.Hour)
	claims := &JWTClaim{
		Id:   user.ID,
		Role: user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	tokenString, err := token.SignedString(jwtKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Ошибка авторизации токена"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"token": tokenString})
}

func JWTAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Авторизация")
		if authHeader == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Хз что но чтото неправильно"})
			c.Abort() //Почему аборт? Аборт это грех!!! ( ЗАВЕРШЕНИЕ ОБРАБОТКИ)
			return
		}

		parts := strings.Split(authHeader, "")
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Неверный формат токена"})
			c.Abort()
			return
		}

		tokenSting := parts[1] // Ивлекаем токен
		claims := JWTClaim{}

		token, err := jwt.ParseWithClaims(tokenSting, claims, func(token *jwt.Token) (interface{}, error) {
			return jwtKey, nil
		})

		if err != nil || !token.Valid {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Токен не валидный"})
			c.Abort()
			return
		}

		var user User
		if err := db.First(&user, claims.ID).Error; err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Пользователь не найден"})
			c.Abort()
			return
		}

		if user.IsBlocked {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Пользователь заблокирован"})
			c.Abort()
			return
		}
		c.Set("user", user)
		c.Next()
	}
}

func RequireRole(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet("user").(User)
		allowed := false

		for _, role := range roles {
			if user.Role == role {
				allowed = true
				break
			}
		}
		if !allowed {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "У пользователя не существующая роль"})
			c.Abort()
			return
		}
		c.Next()
	}
}

func blockUser(c *gin.Context) {
	userID := c.Param("user_id")
	id, err := strconv.ParseUint(userID, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Неверный ID пользователя"})
		return
	}

	var user User
	if err := db.First(&user, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Пользователь не найден"})
		return
	}

	user.IsBlocked = true
	db.Save(&user)
	c.JSON(http.StatusOK, gin.H{"message": "Пользователь успешно заблокирован"})
}

func getForecast(c *gin.Context) {
	cityID := c.Param("city_id")

	var city City

	if err := db.First(&city, cityID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Город не найден"})
		return
	}
	url := fmt.Sprintf("https://api.open-meteo.com/v1/forecast?latitude=%f&longitude=%f&daily=temperature_2m_max,temperature_2m_min,temperature_2m_mean&timezone=auto&forecast_days=7",
		city.Lat, city.Lon)

	resp, err := http.Get(url)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось получить прогноз"})
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	var data map[string]interface{}
	json.Unmarshal(body, &data)

	c.JSON(http.StatusOK, data["daily"])
}

func getAverageTemp(c *gin.Context) {
	cityID := c.Query("city_id")
	cityName := c.Query("city")
	region := c.Query("region")

	now := time.Now()
	endDate := now.Format("2006-01-02")
	startDate := now.AddDate(0, 0, -30).Format("2006-01-02")

	var cities []City
	if cityID != "" {
		var city City
		if err := db.First(&city, cityID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Город не найден"})
			return
		}
		cities = []City{city}
	} else if cityName != "" {
		db.Where("name = ?", cityName).Find(&cities)
		if len(cities) == 0 {
			c.JSON(http.StatusNotFound, gin.H{"error": "Город не найден"})
			return
		}
	} else if region != "" {

		db.Where("region = ?", region).Find(&cities)
		if len(cities) == 0 {
			c.JSON(http.StatusNotFound, gin.H{"error": "Город не найден"})
			return
		}
	} else {
		c.JSON(http.StatusBadRequest, gin.H{"eror": "Нету ниодного из параметров city_id, city_name, region"})
		return
	}

	var totalAvg float64
	var count int
	for _, city := range cities {
		url := fmt.Sprintf("https://archive-api.open-meteo.com/v1/archive?latitude=%f&longitude=%f&start_date=%s&end_date=%s&daily=temperature_2m_mean&timezone=auto",
			city.Lat, city.Lon, startDate, endDate)

		resp, err := http.Get(url)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		body, _ := io.ReadAll(resp.Body)

		var data map[string]interface{}
		json.Unmarshal(body, &data)

		daily, ok := data["daily"].(map[string]interface{})
		if !ok {
			continue
		}
		temps, ok := daily["temperature_2m_mean"].([]interface{})
		if !ok {
			continue
		}

		var sum float64
		var validCount int
		for _, t := range temps {
			if temp, ok := t.(float64); ok && !math.IsNaN(temp) {
				sum += temp
				validCount++
			}
			if validCount > 0 {
				totalAvg += sum / float64(validCount)
				count++
			}
		}
		if count == 0 {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Ошибка посдсчета средней температуры"})
			return
		}
		avg := totalAvg / float64(count)
		c.JSON(http.StatusOK, gin.H{"average_temperature": fmt.Sprintf("%.1f°C", avg)})
	}
}
