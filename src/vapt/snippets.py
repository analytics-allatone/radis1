"""Remediation configuration snippets (nginx / Apache httpd / IIS web.config)."""

HSTS = {
    "nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
    "apache": 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
    "iis": ('<system.webServer><httpProtocol><customHeaders>\n'
            '  <add name="Strict-Transport-Security" value="max-age=31536000; includeSubDomains" />\n'
            '</customHeaders></httpProtocol></system.webServer>'),
}

HTTPS_REDIRECT = {
    "nginx": "server {\n    listen 80;\n    server_name example.in;\n    return 301 https://$host$request_uri;\n}",
    "apache": "<VirtualHost *:80>\n    ServerName example.in\n    Redirect permanent / https://example.in/\n</VirtualHost>",
    "iis": ('<rewrite><rules><rule name="HTTPS" stopProcessing="true"><match url="(.*)" />\n'
            '  <conditions><add input="{HTTPS}" pattern="off" /></conditions>\n'
            '  <action type="Redirect" url="https://{HTTP_HOST}/{R:1}" redirectType="Permanent" />\n'
            '</rule></rules></rewrite>'),
}

TLS_PROTOCOLS = {
    "nginx": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;",
    "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3",
    "iis": ("Disable TLS 1.0/1.1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL"
            "\\Protocols\\TLS 1.0\\Server (Enabled=0, DisabledByDefault=1), same for TLS 1.1; or use IIS Crypto."),
}

CSP = {
    "nginx": "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'; "
             "frame-ancestors 'self'\" always;",
    "apache": "Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; "
              "base-uri 'self'; frame-ancestors 'self'\"",
    "iis": ('<add name="Content-Security-Policy" value="default-src \'self\'; object-src \'none\'; '
            'base-uri \'self\'; frame-ancestors \'self\'" />'),
}

FRAME = {
    "nginx": "add_header X-Frame-Options \"SAMEORIGIN\" always;\n"
             "# or in the CSP: frame-ancestors 'self'",
    "apache": "Header always set X-Frame-Options \"SAMEORIGIN\"",
    "iis": '<add name="X-Frame-Options" value="SAMEORIGIN" />',
}

NOSNIFF = {
    "nginx": "add_header X-Content-Type-Options \"nosniff\" always;",
    "apache": "Header always set X-Content-Type-Options \"nosniff\"",
    "iis": '<add name="X-Content-Type-Options" value="nosniff" />',
}

REFERRER = {
    "nginx": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
    "apache": "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
    "iis": '<add name="Referrer-Policy" value="strict-origin-when-cross-origin" />',
}

PERMISSIONS = {
    "nginx": "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;",
    "apache": "Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=()\"",
    "iis": '<add name="Permissions-Policy" value="camera=(), microphone=(), geolocation=()" />',
}

COOKIES = {
    "nginx": "proxy_cookie_flags ~ secure httponly samesite=lax;   # nginx ≥ 1.19.3, in the proxied location",
    "apache": "Header always edit Set-Cookie \"^(.*)$\" \"$1; Secure; HttpOnly; SameSite=Lax\"",
    "iis": ('<system.web><httpCookies requireSSL="true" httpOnlyCookies="true" sameSite="Lax" /></system.web>\n'
            '<!-- or set the flags where the application creates the cookie -->'),
}

CORS = {
    "nginx": ("map $http_origin $cors_ok { default \"\"; \"https://app.example.in\" $http_origin; }\n"
              "add_header Access-Control-Allow-Origin $cors_ok always;\n"
              "add_header Vary Origin always;"),
    "apache": ("SetEnvIf Origin \"^https://app\\.example\\.in$\" CORS_OK=$0\n"
               "Header always set Access-Control-Allow-Origin %{CORS_OK}e env=CORS_OK\n"
               "Header always merge Vary Origin"),
    "iis": "Use the IIS CORS module with an explicit <add origin=\"https://app.example.in\" allowCredentials=\"true\" />",
}

METHODS = {
    "nginx": "if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) { return 405; }",
    "apache": "TraceEnable off\n<LimitExcept GET POST HEAD OPTIONS>\n    Require all denied\n</LimitExcept>",
    "iis": ('<security><requestFiltering><verbs allowUnlisted="true">\n'
            '  <add verb="TRACE" allowed="false" /><add verb="TRACK" allowed="false" />\n'
            '</verbs></requestFiltering></security>'),
}

BANNER = {
    "nginx": "server_tokens off;\nproxy_hide_header X-Powered-By;",
    "apache": "ServerTokens Prod\nServerSignature Off\nHeader always unset X-Powered-By",
    "iis": ('<security><requestFiltering removeServerHeader="true" /></security>\n'
            '<httpProtocol><customHeaders><remove name="X-Powered-By" /></customHeaders></httpProtocol>\n'
            '<!-- php.ini: expose_php = Off; web.config <httpRuntime enableVersionHeader="false" /> -->'),
}

DIRLIST = {
    "nginx": "autoindex off;",
    "apache": "Options -Indexes",
    "iis": '<directoryBrowse enabled="false" />',
}

DENY_PATH = {
    "nginx": "location ~ /\\.(?!well-known) { deny all; }\nlocation ~* \\.(zip|tar|gz|tgz|sql|bak|old)$ { deny all; }",
    "apache": ("<DirectoryMatch \"/\\.(?!well-known)\">\n    Require all denied\n</DirectoryMatch>\n"
               "<FilesMatch \"\\.(zip|tar|gz|tgz|sql|bak|old)$\">\n    Require all denied\n</FilesMatch>"),
    "iis": ('<security><requestFiltering><hiddenSegments>\n'
            '  <add segment=".git" /><add segment=".env" />\n'
            '</hiddenSegments></requestFiltering></security>'),
}

STATUS_PAGE = {
    "nginx": "location = /nginx_status { stub_status; allow 127.0.0.1; deny all; }",
    "apache": "<Location \"/server-status\">\n    SetHandler server-status\n    Require ip 127.0.0.1\n</Location>",
    "iis": "Remove the page or restrict it with IP and Domain Restrictions.",
}

RESTRICT_ADMIN = {
    "nginx": "location /admin/ { allow 10.0.0.0/8; deny all; }",
    "apache": "<Location \"/admin/\">\n    Require ip 10.0.0.0/8\n</Location>",
    "iis": ('<location path="admin"><system.webServer><security><ipSecurity allowUnlisted="false">\n'
            '  <add ipAddress="10.0.0.0" subnetMask="255.0.0.0" allowed="true" />\n'
            '</ipSecurity></security></system.webServer></location>'),
}

ERRORS = {
    "nginx": "proxy_intercept_errors on;\nerror_page 500 502 503 504 /50x.html;",
    "apache": "ErrorDocument 500 /errors/500.html\nErrorDocument 404 /errors/404.html",
    "iis": '<httpErrors errorMode="DetailedLocalOnly" />\n<customErrors mode="RemoteOnly" />',
}
