#include <cstdlib>
#include <iostream>
#include <string>

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <libpq-fe.h>

namespace {
using json = nlohmann::json;

bool database_is_ready(const char* database_url) {
    if (database_url == nullptr || std::string(database_url).empty()) {
        std::cerr << "DATABASE_URL is not configured\n";
        return false;
    }

    PGconn* connection = PQconnectdb(database_url);
    if (connection == nullptr || PQstatus(connection) != CONNECTION_OK) {
        if (connection != nullptr) {
            std::cerr << "PostgreSQL connection failed: "
                      << PQerrorMessage(connection) << '\n';
            PQfinish(connection);
        }
        return false;
    }

    PGresult* result = PQexec(connection, "SELECT 1");
    const bool ready =
        result != nullptr &&
        PQresultStatus(result) == PGRES_TUPLES_OK &&
        PQntuples(result) == 1 &&
        std::string(PQgetvalue(result, 0, 0)) == "1";

    if (!ready) {
        std::cerr << "PostgreSQL health query failed: "
                  << PQerrorMessage(connection) << '\n';
    }

    if (result != nullptr) {
        PQclear(result);
    }
    PQfinish(connection);
    return ready;
}

int configured_port() {
    const char* value = std::getenv("PORT");
    if (value == nullptr || *value == '\0') {
        return 8080;
    }

    try {
        const int port = std::stoi(value);
        return (port >= 1 && port <= 65535) ? port : 8080;
    } catch (...) {
        return 8080;
    }
}
}  // namespace

int main() {
    const int port = configured_port();
    httplib::Server server;

    server.Get("/api/health", [](const httplib::Request&, httplib::Response& response) {
        const bool ready = database_is_ready(std::getenv("DATABASE_URL"));
        const json body = {
            {"ok", ready},
            {"database", ready ? "postgresql" : "unavailable"}
        };

        response.status = ready ? 200 : 503;
        response.set_header("Cache-Control", "no-store");
        response.set_content(body.dump(), "application/json; charset=utf-8");
    });

    std::cout << "Waves Knowledge Hub C++ API listening on 0.0.0.0:"
              << port << '\n';

    if (!server.listen("0.0.0.0", port)) {
        std::cerr << "Could not start the HTTP server on port " << port << '\n';
        return 1;
    }

    return 0;
}
