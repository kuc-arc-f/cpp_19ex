// qr.hpp
#pragma once
#include <string>
namespace qr {
// 任意文字列をQRコード(SVG)にする。otpauth:// でもURLでもJSONでも可
std::string svg(const std::string& text, int border = 4, int scale = 6);
}