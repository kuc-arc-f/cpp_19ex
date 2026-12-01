# otp_7

 Version: 0.9.1

 date    : 2026/12/01
 
 update :

***

C++ cpp-httplib , phone Authrize PostgreSQL Example

* phone app: Google Authenticator
* PostgreSQL DB
* cpp-httplib
* gcc version 14.2.0
* Linux

***
### related C++ API Server

https://github.com/kuc-arc-f/cpp_auth_phone_pg

***
### stup

```
sudo apt install g++ cmake libpq-dev libssl-dev postgresql
```

* Table: schema.sql
***
* build
```
tar xzf otpapi.tar.gz && cd otpapi
# DB 作成 → schema.sql を流す（README 参照）
cmake -B build && cmake --build build -j
DATABASE_URL="host=127.0.0.1 dbname=mydb user=root password=admin" ./build/otpapi
```
***
### version
* V_0_9_1: new

***
### blog

