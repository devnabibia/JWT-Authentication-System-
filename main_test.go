package main

import (
 "net/http"
 "encoding/json"
 "context"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

func TestPasswordHashAndVerify(t *testing.T) {
 encoded,err:=passwordHash("correct horse battery staple")
 if err!=nil {t.Fatal(err)}
 if verifyPassword(encoded,"wrong password") {t.Fatal("wrong password accepted")}
 if !verifyPassword(encoded,"correct horse battery staple") {t.Fatal("valid password rejected")}
}
func TestJWTSignAndVerify(t *testing.T) {
 app,err:=newApp(t.TempDir()+"/auth.json",strings.Repeat("a",40),strings.Repeat("b",40))
 if err!=nil {t.Fatal(err)}
 now:=time.Now()
 token,err:=app.sign(claims{Sub:"user-1",Role:"user",Type:"access",JTI:"token-1",Iss:issuer,Iat:now.Unix(),Exp:now.Add(time.Minute).Unix()},app.accessKey)
 if err!=nil {t.Fatal(err)}
 got,err:=verify(token,app.accessKey)
 if err!=nil {t.Fatal(err)}
 if got.Sub!="user-1"||got.Type!="access" {t.Fatalf("unexpected claims: %+v",got)}
 if _,err=verify(token,app.refreshKey);err==nil {t.Fatal("token verified with wrong key")}
}
func TestExpiredJWTRejected(t *testing.T) {
 key:=[]byte(strings.Repeat("x",40))
 now:=time.Now()
 token,err:=(&App{}).sign(claims{Sub:"u",Role:"user",Type:"access",JTI:"j",Iss:issuer,Iat:now.Add(-time.Hour).Unix(),Exp:now.Add(-time.Minute).Unix()},key)
 if err!=nil {t.Fatal(err)}
 if _,err=verify(token,key);err==nil {t.Fatal("expired token accepted")}
}
func TestBearerParsing(t *testing.T) {
 r:=httptest.NewRequest(http.MethodGet,"/",nil)
 r.Header.Set("Authorization","Bearer abc.def")
 if bearer(r)!="abc.def" {t.Fatal("Bearer token not parsed")}
 r.Header.Set("Authorization","abc.def")
 if bearer(r)!="" {t.Fatal("raw token should be rejected")}
}
func TestRegistrationAndLogin(t *testing.T) {
 app,err:=newApp(t.TempDir()+"/auth.json",strings.Repeat("a",40),strings.Repeat("b",40))
 if err!=nil {t.Fatal(err)}
 body:=`{"username":"tester","email":"tester@example.com","password":"a-long-test-password"}`
 rec:=httptest.NewRecorder()
 app.register(rec,httptest.NewRequest(http.MethodPost,"/api/v1/auth/register",strings.NewReader(body)))
 if rec.Code!=http.StatusCreated {t.Fatalf("register status %d: %s",rec.Code,rec.Body.String())}
 rec=httptest.NewRecorder()
 app.login(rec,httptest.NewRequest(http.MethodPost,"/api/v1/auth/login",strings.NewReader(`{"username":"tester","password":"a-long-test-password"}`)))
 if rec.Code!=http.StatusOK {t.Fatalf("login status %d: %s",rec.Code,rec.Body.String())}
}


func TestRefreshRotationAndLogoutRevocation(t *testing.T) {
 app,err:=newApp(t.TempDir()+"/auth.json",strings.Repeat("a",40),strings.Repeat("b",40))
 if err!=nil { t.Fatal(err) }
 body:=`{"username":"rotate-user","email":"rotate@example.com","password":"a-long-test-password"}`
 rec:=httptest.NewRecorder()
 app.register(rec,httptest.NewRequest(http.MethodPost,"/api/v1/auth/register",strings.NewReader(body)))
 if rec.Code!=http.StatusCreated { t.Fatalf("register status %d: %s",rec.Code,rec.Body.String()) }
 rec=httptest.NewRecorder()
 app.login(rec,httptest.NewRequest(http.MethodPost,"/api/v1/auth/login",strings.NewReader(`{"username":"rotate-user","password":"a-long-test-password"}`)))
 if rec.Code!=http.StatusOK { t.Fatalf("login status %d: %s",rec.Code,rec.Body.String()) }
 var first tokenPair
 if err=json.Unmarshal(rec.Body.Bytes(),&first);err!=nil { t.Fatal(err) }

 refresh:=func(token string)*httptest.ResponseRecorder {
  request:=httptest.NewRequest(http.MethodPost,"/api/v1/auth/refresh",strings.NewReader(`{"refresh_token":"`+token+`"}`))
  response:=httptest.NewRecorder();app.refresh(response,request);return response
 }
 rotated:=refresh(first.RefreshToken)
 if rotated.Code!=http.StatusOK { t.Fatalf("refresh status %d: %s",rotated.Code,rotated.Body.String()) }
 var second tokenPair
 if err=json.Unmarshal(rotated.Body.Bytes(),&second);err!=nil { t.Fatal(err) }
 if second.RefreshToken==first.RefreshToken { t.Fatal("refresh token was not rotated") }
 if replay:=refresh(first.RefreshToken);replay.Code!=http.StatusUnauthorized { t.Fatalf("old refresh token replay status %d",replay.Code) }

 logoutReq:=httptest.NewRequest(http.MethodPost,"/api/v1/auth/logout",strings.NewReader(`{"refresh_token":"`+second.RefreshToken+`"}`))
 logoutReq=logoutReq.WithContext(context.WithValue(logoutReq.Context(),contextKey{},User{ID:func()string{ app.mu.Lock();defer app.mu.Unlock();for _,u:=range app.db.Users{return u.ID};return "" }()}))
 logoutResp:=httptest.NewRecorder();app.logout(logoutResp,logoutReq)
 if logoutResp.Code!=http.StatusOK { t.Fatalf("logout status %d: %s",logoutResp.Code,logoutResp.Body.String()) }
 if revoked:=refresh(second.RefreshToken);revoked.Code!=http.StatusUnauthorized { t.Fatalf("revoked refresh token status %d",revoked.Code) }
}
