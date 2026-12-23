#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <thread>

static constexpr int     DEFAULT_PORT = 8080;
static constexpr int     BACKLOG      = 16;
static constexpr size_t  MAX_BODY     = 1 << 20; // 1 MiB

// ── HTTP primitives ────────────────────────────────────────────────────────

static std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    return s;
}

struct Request {
    std::string           method;
    std::string           path;
    std::optional<size_t> content_length;
    std::string           body;
};

static std::optional<Request> parse_request(int fd) {
    std::string raw;
    raw.reserve(4096);
    char buf[4096];

    // Read until we have the full header section.
    while (raw.find("\r\n\r\n") == std::string::npos) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) return std::nullopt;
        raw.append(buf, static_cast<size_t>(n));
        if (raw.size() > 8192) return std::nullopt;
    }

    size_t     header_end    = raw.find("\r\n\r\n") + 4;
    std::string header_block = raw.substr(0, header_end);
    std::string body_so_far  = raw.substr(header_end);

    std::istringstream ss(header_block);
    std::string        request_line;
    std::getline(ss, request_line);
    if (!request_line.empty() && request_line.back() == '\r')
        request_line.pop_back();

    Request     req;
    std::string version;
    {
        std::istringstream rss(request_line);
        rss >> req.method >> req.path >> version;
    }

    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) break;
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string key = to_lower(line.substr(0, colon));
        std::string val = line.substr(colon + 1);
        auto        s   = val.find_first_not_of(" \t");
        if (s != std::string::npos) val = val.substr(s);
        if (key == "content-length") {
            try { req.content_length = std::stoul(val); } catch (...) {}
        }
    }

    if (req.content_length) {
        size_t cl = *req.content_length;
        if (cl > MAX_BODY) return std::nullopt;
        req.body = std::move(body_so_far);
        while (req.body.size() < cl) {
            size_t  want = std::min(sizeof(buf), cl - req.body.size());
            ssize_t n    = recv(fd, buf, want, 0);
            if (n <= 0) break;
            req.body.append(buf, static_cast<size_t>(n));
        }
        req.body.resize(cl);
    }

    return req;
}

static void send_response(int fd, const char* response) {
    send(fd, response, strlen(response), MSG_NOSIGNAL);
}

// ── Clipboard ──────────────────────────────────────────────────────────────

static bool write_clipboard(const std::string& text) {
    FILE* pipe = popen("xclip -selection clipboard", "w");
    if (!pipe) return false;
    fwrite(text.data(), 1, text.size(), pipe);
    return pclose(pipe) == 0;
}

// ── Request handler ────────────────────────────────────────────────────────

static void handle_client(int fd) {
    auto req_opt = parse_request(fd);

    if (!req_opt) {
        send_response(fd,
            "HTTP/1.1 400 Bad Request\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 11\r\n"
            "Connection: close\r\n"
            "\r\n"
            "Bad Request");
    } else if (req_opt->path != "/clipboard") {
        send_response(fd,
            "HTTP/1.1 404 Not Found\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 9\r\n"
            "Connection: close\r\n"
            "\r\n"
            "Not Found");
    } else if (req_opt->method != "POST") {
        send_response(fd,
            "HTTP/1.1 405 Method Not Allowed\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 18\r\n"
            "Allow: POST\r\n"
            "Connection: close\r\n"
            "\r\n"
            "Method Not Allowed");
    } else if (!write_clipboard(req_opt->body)) {
        std::cerr << "xclip failed — is DISPLAY set and xclip installed?\n";
        send_response(fd,
            "HTTP/1.1 500 Internal Server Error\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 12\r\n"
            "Connection: close\r\n"
            "\r\n"
            "xclip failed");
    } else {
        std::cout << "Clipboard updated (" << req_opt->body.size() << " bytes)\n";
        send_response(fd,
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 2\r\n"
            "Connection: close\r\n"
            "\r\n"
            "OK");
    }

    close(fd);
}

// ── Entry point ────────────────────────────────────────────────────────────

int main(int argc, char* argv[]) {
    int port = DEFAULT_PORT;
    if (argc == 2) {
        try { port = std::stoi(argv[1]); } catch (...) {}
    }

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(static_cast<uint16_t>(port));
    if (inet_aton("127.0.0.1", &addr.sin_addr) == 0) {
        std::cerr << "inet_aton failed\n";
        return 1;
    }

    if (bind(server_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }
    if (listen(server_fd, BACKLOG) < 0) {
        perror("listen"); return 1;
    }

    std::cout << "Listening on 127.0.0.1:" << port << "\n";
    std::cout << "Usage: POST http://127.0.0.1:" << port << "/clipboard\n";

    for (;;) {
        sockaddr_in client_addr{};
        socklen_t   client_len = sizeof(client_addr);
        int         client_fd  = accept(server_fd,
                                        reinterpret_cast<sockaddr*>(&client_addr),
                                        &client_len);
        if (client_fd < 0) { perror("accept"); continue; }
        std::thread(handle_client, client_fd).detach();
    }
}
