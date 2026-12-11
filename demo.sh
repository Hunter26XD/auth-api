#!/usr/bin/env bash
# Demo luồng register -> login -> me, các trường hợp 401 và rate limit.
# Yêu cầu server đang chạy ở $BASE (mặc định http://localhost:3000)
BASE=${BASE:-http://localhost:3000}
call() { echo "\$ curl $*"; curl -s -w "\n[HTTP %{http_code}]\n\n" "$@"; }

echo "===== 1. REGISTER ====="
call -X POST $BASE/register -H "Content-Type: application/json" -d '{"email":"alice@example.com","password":"MatKhau@123"}'

echo "===== 2. LOGIN ====="
echo "\$ curl -X POST $BASE/login ..."
RESP=$(curl -s -X POST $BASE/login -H "Content-Type: application/json" -d '{"email":"alice@example.com","password":"MatKhau@123"}')
echo "$RESP"; echo
TOKEN=$(echo "$RESP" | sed -E 's/.*"token":"([^"]+)".*/\1/')

echo "===== 3. ME (token hợp lệ) ====="
call $BASE/me -H "Authorization: Bearer $TOKEN"

echo "===== 4. ME không có token -> 401 ====="
call $BASE/me

echo "===== 5. ME với token bị sửa 1 ký tự payload -> 401 ====="
IFS='.' read -r H P S <<< "$TOKEN"
P2="${P:0:10}$( [ "${P:10:1}" = "A" ] && echo B || echo A )${P:11}"
call $BASE/me -H "Authorization: Bearer $H.$P2.$S"

echo "===== 6. Sai email vs sai mật khẩu -> cùng thông điệp ====="
call -X POST $BASE/login -H "Content-Type: application/json" -d '{"email":"khongton@example.com","password":"MatKhau@123"}'
call -X POST $BASE/login -H "Content-Type: application/json" -d '{"email":"alice@example.com","password":"sai-mat-khau"}'

echo "===== 7. Rate limit: thêm 4 lần sai (tổng 5), lần sau bị khóa ====="
for i in 2 3 4 5; do
  curl -s -o /dev/null -w "Lần sai #$i -> HTTP %{http_code}\n" -X POST $BASE/login -H "Content-Type: application/json" -d '{"email":"alice@example.com","password":"sai"}'
done
echo
echo "Lần thử tiếp theo (kể cả mật khẩu ĐÚNG):"
call -i -X POST $BASE/login -H "Content-Type: application/json" -d '{"email":"alice@example.com","password":"MatKhau@123"}'
