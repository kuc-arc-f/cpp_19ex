# otp_6

 Version: 0.9.1

 date    : 2026/12/01
 
 update :

***

C++ cpp-httplib , phone Authrize SQLite Example

* phone app: Google Authenticator
* SQLite DB
* cpp-httplib
* gcc version 14.2.0
* Linux

***
### related C++ Server

https://github.com/kuc-arc-f/cpp_auth_phone

***
### stup

```
sudo apt update
sudo apt install -y build-essential cmake git libssl-dev libsqlite3-dev oathtool
```

***
* build
```
mkdir build && cd build
cmake .. && make -j$(nproc)
cd ..
COOKIE_SECURE=0 OTP_ISSUER="MyService" ./build/otp_auth
# → http://127.0.0.1:8080/
```

***
### version
* V_0_9_1: new

***
### blog

