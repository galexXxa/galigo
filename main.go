package main

import (
	"database/sql"
	"html/template"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/joho/godotenv"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

var db *sql.DB
var jwtSecret []byte

func main() {
	_ = godotenv.Load() // Load .env jika ada
	// Cek apakah JWT_SECRET sudah diset, jika tidak
	jwtSecret = []byte(os.Getenv("JWT_SECRET"))
	if len(jwtSecret) == 0 {
		log.Fatal("JWT_SECRET environment variable tidak diset!")
	}
	// 1. Pastikan folder data tersedia & buka koneksi SQLite
	os.MkdirAll("./data", 0755)
	var err error
	db, err = sql.Open("sqlite", "./data/database.db")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	// 2. Aktifkan mode WAL agar baca/tulis cepat & buat tabel users
	db.Exec(`PRAGMA journal_mode = WAL;`)
	db.Exec(`PRAGMA synchronous = NORMAL;`)
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL
	);`)
	if err != nil {
		log.Fatal(err)
	}

	// Buat akun admin awal jika tabel masih kosong (Username: admin, Pass: admin123)
	seedAdminUser()

	// 3. Routing Web & REST API
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", showLoginPage)
	mux.HandleFunc("POST /login", handleLogin)
	mux.HandleFunc("GET /dashboard", authMiddleware(showDashboardPage))
	mux.HandleFunc("GET /api/status", authMiddleware(apiStatusHandler))

	log.Println("Server berjalan di port :8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}

func seedAdminUser() {
	var count int
	db.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
	if count == 0 {
		hash, _ := bcrypt.GenerateFromPassword([]byte("admin123"), bcrypt.DefaultCost)
		db.Exec("INSERT INTO users (username, password_hash) VALUES (?, ?)", "admin", string(hash))
		log.Println("Akun awal dibuat -> admin / admin123")
	}
}

func showLoginPage(w http.ResponseWriter, r *http.Request) {
	tmpl := template.Must(template.ParseFiles("templates/login/login.html"))
	tmpl.Execute(w, nil)
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")

	var hash string
	err := db.QueryRow("SELECT password_hash FROM users WHERE username = ?", username).Scan(&hash)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		http.Error(w, "Username atau password salah", http.StatusUnauthorized)
		return
	}

	// Buat token JWT berlaku 24 jam
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user": username,
		"exp":  time.Now().Add(24 * time.Hour).Unix(),
	})
	tokenString, _ := token.SignedString(jwtSecret)

	// Simpan token di HTTP-only Cookie agar aman dari XSS
	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    tokenString,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_token")
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		token, err := jwt.Parse(cookie.Value, func(t *jwt.Token) (interface{}, error) {
			return jwtSecret, nil
		})
		if err != nil || !token.Valid {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

func showDashboardPage(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("<h1>Selamat datang di Dashboard!</h1><p>Login berhasil.</p>"))
}

func apiStatusHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"ok","database":"sqlite-wal"}`))
}