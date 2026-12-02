# mail_auth_1

 Version: 0.9.1

 date    : 2026/12/01
 
 update :

***

C++ cpp-httplib , Mail Authrize SQLite Example

* SQLite DB
* cpp-httplib
* gcc version 14.2.0
* gmail use
* Linux

***
### setup

```
sudo apt install build-essential cmake pkg-config libsqlite3-dev libcurl4-openssl-dev libsodium-dev
cmake -B build && cmake --build build -j
```

***
* env-value
```
export GMAIL_USER="you@gmail.com"
export GMAIL_APP_PASSWORD="abcdefghijklmnop"
export OTP_SECRET="$(openssl rand -hex 32)"
./build/otp_auth
# http://127.0.0.1:8080
```
***
### エンドポイント	内容
```
POST /api/register	{email, password} で登録し、確認用 OTP をメール送信
POST /api/verify-email	{email, otp} でメール確認、続けてログイン状態になる
POST /api/login	{email, password} でパスワードを確認し、OTP をメール送信
POST /api/login/verify	{email, otp} でセッション Cookie を発行
GET /api/me	ログイン中のユーザー情報（認証必須 API の例）
POST /api/logout	セッション削除
```

***
* Test-code
* register
```
curl -X POST localhost:8080/api/register \
 -H 'content-type: application/json' \
 -d '{"email":"a@example.com","password":"password123"}'
```

***
* verify-email
```
curl -X POST localhost:8080/api/verify-email \
 -H 'content-type: application/json' \
 -d '{"email":"a@example.com","otp":"883973"}'
```

***
* Login
```
curl -X POST localhost:8080/api/login \
 -H 'content-type: application/json' \
 -d '{"email":"a@example.com","password":"password123"}'
```

***

* login-verify
```
curl -X POST localhost:8080/api/login/verify \
 -H 'content-type: application/json' \
 -d '{"email":"a@example.com","otp":"385444"}'
```

***
### version
* V_0_9_1: new

***
### blog

