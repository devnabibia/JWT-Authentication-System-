package main

import (
 "context"
 "crypto/hmac"
 "crypto/rand"
 "crypto/sha256"
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "log"
 "net/http"
 "net"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "time"
)

const (
 accessTTL = 15*time.Minute
 refreshTTL = 7*24*time.Hour
 issuer = "jwt-auth-system"
)

type User struct { ID string `json:"id"`; Username string `json:"username"`; Email string `json:"email"`; PasswordHash string `json:"password_hash"`; Role string `json:"role"`; CreatedAt time.Time `json:"created_at"` }
type Session struct { UserID string `json:"user_id"`; ExpiresAt time.Time `json:"expires_at"` }
type database struct { Users map[string]User `json:"users"`; Sessions map[string]Session `json:"sessions"` }
type App struct { mu sync.Mutex; db database; path string; accessKey, refreshKey []byte; limiter *rateLimiter }
type rateLimiter struct { mu sync.Mutex; hits map[string][]time.Time }
type claims struct { Sub string `json:"sub"`; Role string `json:"role"`; Type string `json:"typ"`; JTI string `json:"jti"`; Iss string `json:"iss"`; Iat int64 `json:"iat"`; Exp int64 `json:"exp"` }
type credentials struct { Username string `json:"username"`; Email string `json:"email"`; Password string `json:"password"` }
type tokenPair struct { AccessToken string `json:"access_token"`; RefreshToken string `json:"refresh_token"`; TokenType string `json:"token_type"`; ExpiresIn int64 `json:"expires_in"` }

func main() {
 access := os.Getenv("JWT_ACCESS_SECRET"); refresh := os.Getenv("JWT_REFRESH_SECRET")
 if len(access)<32 || len(refresh)<32 { log.Fatal("JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must each contain at least 32 characters") }
 path:=os.Getenv("DATA_FILE"); if path=="" { path="data/auth.json" }
 app,err:=newApp(path,access,refresh); if err!=nil { log.Fatal(err) }
 mux:=http.NewServeMux()
 mux.HandleFunc("GET /health",func(w http.ResponseWriter,r *http.Request){ writeJSON(w,200,map[string]string{"status":"ok"}) })
 mux.HandleFunc("POST /api/v1/auth/register",app.register)
 mux.HandleFunc("POST /api/v1/auth/login",app.login)
 mux.HandleFunc("POST /api/v1/auth/refresh",app.refresh)
 mux.HandleFunc("POST /api/v1/auth/logout",app.auth(app.logout))
 mux.HandleFunc("GET /api/v1/auth/me",app.auth(app.me))
 mux.HandleFunc("GET /api/v1/general",app.auth(app.general))
 mux.HandleFunc("GET /api/v1/admin",app.auth(app.admin))
 addr:=os.Getenv("ADDR"); if addr=="" { addr=":8080" }
 srv:=&http.Server{Addr:addr,Handler:app.securityHeaders(app.rateLimit(mux)),ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:15*time.Second,IdleTimeout:60*time.Second}
 log.Printf("JWT API listening on %s",addr); log.Fatal(srv.ListenAndServe())
}

func newApp(path,access,refresh string)(*App,error){
 a:=&App{path:path,accessKey:[]byte(access),refreshKey:[]byte(refresh),limiter:&rateLimiter{hits:map[string][]time.Time{}}}
 a.db=database{Users:map[string]User{},Sessions:map[string]Session{}}
 b,err:=os.ReadFile(path); if err==nil { if err=json.Unmarshal(b,&a.db); err!=nil{return nil,fmt.Errorf("decode database: %w",err)} } else if !errors.Is(err,os.ErrNotExist){return nil,err}
 if a.db.Users==nil {a.db.Users=map[string]User{}}; if a.db.Sessions==nil {a.db.Sessions=map[string]Session{}}
 // Optional administrator bootstrap; no default credentials are created.
 if name,pw:=os.Getenv("ADMIN_USERNAME"),os.Getenv("ADMIN_PASSWORD"); name!=""&&pw!="" { email:=strings.ToLower(strings.TrimSpace(os.Getenv("ADMIN_EMAIL"))); if email==""||len(pw)<10{return nil,errors.New("ADMIN_EMAIL and an ADMIN_PASSWORD of at least 10 characters are required for admin bootstrap")}; found:=false; for _,u:=range a.db.Users { if u.Role=="admin" {found=true;break} }; if !found { hash,e:=passwordHash(pw);if e!=nil{return nil,e};id,e:=randomID();if e!=nil{return nil,e};a.db.Users[id]=User{ID:id,Username:name,Email:email,PasswordHash:hash,Role:"admin",CreatedAt:time.Now().UTC()};if e=a.saveLocked();e!=nil{return nil,e} } }
 return a,nil
}
func (a *App) saveLocked()error{
 if err:=os.MkdirAll(filepath.Dir(a.path),0700); err!=nil{return err}
 b,err:=json.MarshalIndent(a.db,"","  "); if err!=nil{return err}
 tmp:=a.path+".tmp"; if err=os.WriteFile(tmp,b,0600); err!=nil{return err}
 return os.Rename(tmp,a.path)
}
func writeJSON(w http.ResponseWriter,status int,v any){w.Header().Set("Content-Type","application/json"); w.WriteHeader(status); _=json.NewEncoder(w).Encode(v)}
func fail(w http.ResponseWriter,status int,msg string){writeJSON(w,status,map[string]string{"error":msg})}
func decode(w http.ResponseWriter,r *http.Request,v any)bool{r.Body=http.MaxBytesReader(w,r.Body,1<<20); d:=json.NewDecoder(r.Body); d.DisallowUnknownFields(); if err:=d.Decode(v); err!=nil{fail(w,400,"Invalid JSON request");return false}; if err:=d.Decode(&struct{}{}); err!=io.EOF{fail(w,400,"Request must contain one JSON object");return false}; return true}
func randomID()(string,error){b:=make([]byte,24); if _,e:=rand.Read(b);e!=nil{return "",e}; return hex.EncodeToString(b),nil}
func passwordHash(password string)(string,error){salt:=make([]byte,16);if _,e:=rand.Read(salt);e!=nil{return "",e}; sum:=pbkdf2([]byte(password),salt,120000,32);return "pbkdf2-sha256$120000$"+base64.RawStdEncoding.EncodeToString(salt)+"$"+base64.RawStdEncoding.EncodeToString(sum),nil}
func pbkdf2(password,salt []byte,iter,n int)[]byte{out:=make([]byte,0,n);for block:=uint32(1);len(out)<n;block++{mac:=hmac.New(sha256.New,password);mac.Write(salt);mac.Write([]byte{byte(block>>24),byte(block>>16),byte(block>>8),byte(block)});u:=mac.Sum(nil);t:=append([]byte(nil),u...);for i:=1;i<iter;i++{mac=hmac.New(sha256.New,password);mac.Write(u);u=mac.Sum(nil);for j:=range t{t[j]^=u[j]}};out=append(out,t...)};return out[:n]}
func verifyPassword(encoded,password string)bool{p:=strings.Split(encoded,"$");if len(p)!=4||p[0]!="pbkdf2-sha256"||p[1]!="120000"{return false};salt,e1:=base64.RawStdEncoding.DecodeString(p[2]);want,e2:=base64.RawStdEncoding.DecodeString(p[3]);if e1!=nil||e2!=nil{return false};got:=pbkdf2([]byte(password),salt,120000,len(want));return hmac.Equal(got,want)}
func (a *App) sign(c claims,key []byte)(string,error){h,_:=json.Marshal(map[string]string{"alg":"HS256","typ":"JWT"});p,e:=json.Marshal(c);if e!=nil{return "",e};body:=base64.RawURLEncoding.EncodeToString(h)+"."+base64.RawURLEncoding.EncodeToString(p);m:=hmac.New(sha256.New,key);m.Write([]byte(body));return body+"."+base64.RawURLEncoding.EncodeToString(m.Sum(nil)),nil}
func verify(token string,key []byte)(claims,error){var c claims;parts:=strings.Split(token,".");if len(parts)!=3{return c,errors.New("invalid token")};head,e:=base64.RawURLEncoding.DecodeString(parts[0]);if e!=nil{return c,e};var h map[string]string;if json.Unmarshal(head,&h)!=nil||h["alg"]!="HS256"||h["typ"]!="JWT"{return c,errors.New("invalid token header")};sig,e:=base64.RawURLEncoding.DecodeString(parts[2]);if e!=nil{return c,e};m:=hmac.New(sha256.New,key);m.Write([]byte(parts[0]+"."+parts[1]));if !hmac.Equal(sig,m.Sum(nil)){return c,errors.New("invalid signature")};payload,e:=base64.RawURLEncoding.DecodeString(parts[1]);if e!=nil{return c,e};if e=json.Unmarshal(payload,&c);e!=nil{return c,e};now:=time.Now().Unix();if c.Iss!=issuer||c.Exp<=now||c.Iat>now+60||c.Sub==""||c.JTI==""{return c,errors.New("expired or invalid claims")};return c,nil}
func (a *App) issue(u User)(tokenPair,string,error){id,e:=randomID();if e!=nil{return tokenPair{},"",e};now:=time.Now();ac,e:=a.sign(claims{Sub:u.ID,Role:u.Role,Type:"access",JTI:id,Iss:issuer,Iat:now.Unix(),Exp:now.Add(accessTTL).Unix()},a.accessKey);if e!=nil{return tokenPair{},"",e};rid,e:=randomID();if e!=nil{return tokenPair{},"",e};rt,e:=a.sign(claims{Sub:u.ID,Role:u.Role,Type:"refresh",JTI:rid,Iss:issuer,Iat:now.Unix(),Exp:now.Add(refreshTTL).Unix()},a.refreshKey);if e!=nil{return tokenPair{},"",e};return tokenPair{AccessToken:ac,RefreshToken:rt,TokenType:"Bearer",ExpiresIn:int64(accessTTL.Seconds())},rid,nil}
func tokenHash(s string)string{h:=sha256.Sum256([]byte(s));return hex.EncodeToString(h[:])}
func (a *App) register(w http.ResponseWriter,r *http.Request){var in credentials;if !decode(w,r,&in){return};in.Username=strings.TrimSpace(in.Username);in.Email=strings.ToLower(strings.TrimSpace(in.Email));if len(in.Username)<3||len(in.Username)>40||len(in.Password)<10||len(in.Password)>128||!strings.Contains(in.Email,"@"){fail(w,400,"Username (3-40), valid email, and password (10-128 characters) are required");return};hash,e:=passwordHash(in.Password);if e!=nil{fail(w,500,"Could not create account");return};id,e:=randomID();if e!=nil{fail(w,500,"Could not create account");return};u:=User{ID:id,Username:in.Username,Email:in.Email,PasswordHash:hash,Role:"user",CreatedAt:time.Now().UTC()};a.mu.Lock();defer a.mu.Unlock();for _,old:=range a.db.Users{if strings.EqualFold(old.Username,u.Username)||old.Email==u.Email{fail(w,409,"Username or email already registered");return}};a.db.Users[u.ID]=u;if e=a.saveLocked();e!=nil{delete(a.db.Users,u.ID);fail(w,500,"Could not save account");return};writeJSON(w,201,map[string]any{"id":u.ID,"username":u.Username,"email":u.Email,"role":u.Role})}
func (a *App) login(w http.ResponseWriter,r *http.Request){var in credentials;if !decode(w,r,&in){return};a.mu.Lock();var u User;for _,v:=range a.db.Users{if strings.EqualFold(v.Username,strings.TrimSpace(in.Username))||v.Email==strings.ToLower(strings.TrimSpace(in.Username)){u=v;break}};a.mu.Unlock();if u.ID==""||!verifyPassword(u.PasswordHash,in.Password){fail(w,401,"Invalid username or password");return};pair,rid,e:=a.issue(u);if e!=nil{fail(w,500,"Could not create session");return};a.mu.Lock();a.db.Sessions[tokenHash(pair.RefreshToken)]=Session{UserID:u.ID,ExpiresAt:time.Now().Add(refreshTTL)};e=a.saveLocked();a.mu.Unlock();if e!=nil{fail(w,500,"Could not save session");return};_ = rid;writeJSON(w,200,pair)}
func (a *App) refresh(w http.ResponseWriter,r *http.Request){var in struct{RefreshToken string `json:"refresh_token"`};if !decode(w,r,&in){return};c,e:=verify(in.RefreshToken,a.refreshKey);if e!=nil||c.Type!="refresh"{fail(w,401,"Invalid refresh token");return};a.mu.Lock();defer a.mu.Unlock();key:=tokenHash(in.RefreshToken);s,ok:=a.db.Sessions[key];if !ok||s.UserID!=c.Sub||time.Now().After(s.ExpiresAt){fail(w,401,"Refresh token revoked or expired");return};u,ok:=a.db.Users[c.Sub];if !ok{delete(a.db.Sessions,key);_=a.saveLocked();fail(w,401,"Invalid session");return};pair,_,e:=a.issue(u);if e!=nil{fail(w,500,"Could not refresh session");return};oldSession:=s;newKey:=tokenHash(pair.RefreshToken);delete(a.db.Sessions,key);a.db.Sessions[newKey]=Session{UserID:u.ID,ExpiresAt:time.Now().Add(refreshTTL)};if e=a.saveLocked();e!=nil{delete(a.db.Sessions,newKey);a.db.Sessions[key]=oldSession;fail(w,500,"Could not rotate session");return};writeJSON(w,200,pair)}
func bearer(r *http.Request)string{v:=strings.TrimSpace(r.Header.Get("Authorization"));p:=strings.SplitN(v," ",2);if len(p)!=2||!strings.EqualFold(p[0],"Bearer"){return ""};return strings.TrimSpace(p[1])}
func (a *App) auth(next http.HandlerFunc)http.HandlerFunc{return func(w http.ResponseWriter,r *http.Request){c,e:=verify(bearer(r),a.accessKey);if e!=nil||c.Type!="access"{fail(w,401,"Unauthorized");return};a.mu.Lock();u,ok:=a.db.Users[c.Sub];a.mu.Unlock();if !ok{fail(w,401,"Unauthorized");return};if u.Role!=c.Role{fail(w,401,"Session no longer valid");return};next(w,r.WithContext(context.WithValue(r.Context(),contextKey{},u))) }}
// A private context key prevents collisions with other middleware.
type contextKey struct{}
func currentUser(r *http.Request) User { u,_:=r.Context().Value(contextKey{}).(User); return u }
func (a *App) logout(w http.ResponseWriter,r *http.Request){var in struct{RefreshToken string `json:"refresh_token"`};if !decode(w,r,&in){return};c,err:=verify(in.RefreshToken,a.refreshKey);if err!=nil||c.Type!="refresh"||c.Sub!=currentUser(r).ID{fail(w,400,"Invalid refresh token");return};a.mu.Lock();key:=tokenHash(in.RefreshToken);session,exists:=a.db.Sessions[key];delete(a.db.Sessions,key);e:=a.saveLocked();if e!=nil&&exists{a.db.Sessions[key]=session};a.mu.Unlock();if e!=nil{fail(w,500,"Could not end session");return};writeJSON(w,200,map[string]string{"message":"Logged out"})}
func (a *App) me(w http.ResponseWriter,r *http.Request){u:=currentUser(r);writeJSON(w,200,map[string]any{"id":u.ID,"username":u.Username,"email":u.Email,"role":u.Role,"created_at":u.CreatedAt})}
func (a *App) general(w http.ResponseWriter,r *http.Request){writeJSON(w,200,map[string]string{"message":"General resource accessed successfully"})}
func (a *App) admin(w http.ResponseWriter,r *http.Request){if currentUser(r).Role!="admin"{fail(w,403,"Forbidden");return};writeJSON(w,200,map[string]string{"message":"Admin resource accessed successfully"})}
func (a *App) rateLimit(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){ip,_,err:=net.SplitHostPort(r.RemoteAddr);if err!=nil{ip=r.RemoteAddr};now:=time.Now();a.limiter.mu.Lock();hits:=a.limiter.hits[ip];fresh:=hits[:0];for _,t:=range hits{if now.Sub(t)<time.Minute{fresh=append(fresh,t)}};if len(fresh)>=60{a.limiter.mu.Unlock();fail(w,429,"Too many requests");return};a.limiter.hits[ip]=append(fresh,now);a.limiter.mu.Unlock();next.ServeHTTP(w,r)})}
func (a *App) securityHeaders(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("X-Content-Type-Options","nosniff");w.Header().Set("X-Frame-Options","DENY");w.Header().Set("Referrer-Policy","no-referrer");w.Header().Set("Cache-Control","no-store");if r.Method==http.MethodOptions{w.WriteHeader(http.StatusNoContent);return};next.ServeHTTP(w,r)})}
