test:
    @pytest -q

build:
    @docker build -t sms-mcp:local .
