.PHONY: setup up down logs test test-completion test-docker-db lint cli

setup:            ## ساخت .env (اگر نیست) و گواهی TLS هدف آزمایشگاهی
	test -f .env || cp .env.example .env
	@echo "[setup] Local DB = DATABASE_URL (localhost:5434) | Docker DB = DOCKER_POSTGRES_* (postgres:5432)"
	cd backend && TEST_CERTS_DIR=$$(pwd)/test_certs python generate_test_cert.py

up:              ## اجرای همه سرویس‌ها
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f backend

test:            ## همه تست‌های آفلاین
	cd backend && python -m unittest discover -s tests -p "test_*.py"

test-completion:
	cd backend && python tests/test_completion.py

test-docker-db:   ## تست جداسازی دیتابیس Local/Docker و رمزهای دارای کاراکتر خاص
	cd backend && python -m unittest discover -s tests -p "test_docker_db_config.py" -v

lint:
	ruff check backend

cli:             ## نصب محلی و اجرای CLI
	pip install -e .
	shadowscanner --help
