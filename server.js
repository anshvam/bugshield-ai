const http = require("http");
const fs = require("fs");
const path = require("path");
const { execFile } = require("child_process");

const PORT = process.env.PORT || 3000;

const server = http.createServer((req, res) => {

    // Open website
    if (req.url === "/" && req.method === "GET") {

        const filePath = path.join(__dirname, "public", "index.html");

        fs.readFile(filePath, (err, data) => {
            if (err) {
                res.writeHead(500);
                res.end("Error loading website");
                return;
            }

            res.writeHead(200, {
                "Content-Type": "text/html"
            });

            res.end(data);
        });

        return;
    }

    // Start Trivy scan
    if (req.url === "/scan" && req.method === "POST") {

        let body = "";

        req.on("data", chunk => {
            body += chunk;
        });

        req.on("end", () => {

            try {
                const { repoUrl } = JSON.parse(body);

                if (!repoUrl || !repoUrl.startsWith("https://github.com/")) {
                    res.writeHead(400, {
                        "Content-Type": "application/json"
                    });

                    res.end(JSON.stringify({
                        error: "Please enter a valid GitHub repository URL."
                    }));

                    return;
                }

                console.log("Scanning:", repoUrl);

                execFile(
                    "trivy",
                    [
                        "repo",
                        repoUrl,
                        "--format",
                        "json"
                    ],
                    (error, stdout, stderr) => {

                        if (error) {
                            console.error(stderr);

                            res.writeHead(500, {
                                "Content-Type": "application/json"
                            });

                            res.end(JSON.stringify({
                                error: "Trivy scan failed."
                            }));

                            return;
                        }

                        res.writeHead(200, {
                            "Content-Type": "application/json"
                        });

                        res.end(stdout);
                    }
                );

            } catch (error) {

                res.writeHead(400, {
                    "Content-Type": "application/json"
                });

                res.end(JSON.stringify({
                    error: "Invalid request."
                }));
            }
        });

        return;
    }

    // Serve CSS and JavaScript files
    if (req.url === "/style.css" || req.url === "/script.js") {

        const fileName = req.url.substring(1);
        const filePath = path.join(__dirname, "public", fileName);

        fs.readFile(filePath, (err, data) => {

            if (err) {
                res.writeHead(404);
                res.end("File not found");
                return;
            }

            const contentType =
                fileName.endsWith(".css")
                    ? "text/css"
                    : "application/javascript";

            res.writeHead(200, {
                "Content-Type": contentType
            });

            res.end(data);
        });

        return;
    }

    res.writeHead(404);
    res.end("Not Found");
});

server.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});

