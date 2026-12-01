// qr.cpp
#include "qr.hpp"
#include "qrcodegen.hpp"
#include <sstream>

namespace qr {
std::string svg(const std::string& text, int border, int scale) {
    auto q = qrcodegen::QrCode::encodeText(text.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
    const int n = q.getSize(), dim = n + border * 2;
    std::ostringstream o;
    o << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
      << "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" "
      << "viewBox=\"0 0 " << dim << " " << dim << "\" "
      << "width=\"" << dim * scale << "\" height=\"" << dim * scale << "\" "
      << "shape-rendering=\"crispEdges\">\n"
      << "<rect width=\"100%\" height=\"100%\" fill=\"#FFFFFF\"/>\n"
      << "<path fill=\"#000000\" d=\"";
    for (int y = 0; y < n; ++y)
        for (int x = 0; x < n; ++x)
            if (q.getModule(x, y))
                o << "M" << x + border << "," << y + border << "h1v1h-1z ";
    o << "\"/>\n</svg>\n";
    return o.str();
}
}