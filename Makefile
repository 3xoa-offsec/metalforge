# METALFORGE AI Makefile
# Production-ready build and deployment automation

.PHONY: help install dev-install test lint format security clean docker run-docker docs

# Default target
help:
	@echo "METALFORGE AI - Available Commands:"
	@echo ""
	@echo "  install      - Install METALFORGE AI for production use"
	@echo "  dev-install  - Install METALFORGE AI for development"
	@echo "  test         - Run test suite"
	@echo "  lint         - Run code linting"
	@echo "  format       - Format code with black"
	@echo "  security     - Run security checks"
	@echo "  clean        - Clean build artifacts"
	@echo "  docker       - Build Docker image"
	@echo "  run-docker   - Run with Docker Compose"
	@echo "  docs         - Generate documentation"
	@echo ""

# Installation targets
install:
	@echo "Installing METALFORGE AI..."
	pip install -r requirements.txt
	pip install -e .
	@echo "✅ Installation complete!"

dev-install:
	@echo "Installing METALFORGE AI for development..."
	pip install -r requirements.txt
	pip install -e ".[dev,ml,security]"
	pre-commit install
	@echo "✅ Development installation complete!"

# Testing targets
test:
	@echo "Running test suite..."
	pytest tests/ -v --cov=metalforge --cov-report=html --cov-report=term
	@echo "✅ Tests complete!"

test-fast:
	@echo "Running fast tests..."
	pytest tests/ -v -x --disable-warnings
	@echo "✅ Fast tests complete!"

# Code quality targets
lint:
	@echo "Running code linting..."
	flake8 metalforge/ tests/
	pylint metalforge/
	@echo "✅ Linting complete!"

format:
	@echo "Formatting code..."
	black metalforge/ tests/
	isort metalforge/ tests/
	@echo "✅ Code formatting complete!"

format-check:
	@echo "Checking code formatting..."
	black --check metalforge/ tests/
	isort --check-only metalforge/ tests/
	@echo "✅ Format check complete!"

# Security targets
security:
	@echo "Running security checks..."
	bandit -r metalforge/ -f json -o security-report.json
	safety check --json --output security-deps.json
	@echo "✅ Security checks complete!"

# Docker targets
docker:
	@echo "Building Docker image..."
	docker build -f docker/Dockerfile -t metalforge-ai:latest .
	@echo "✅ Docker image built!"

run-docker:
	@echo "Starting METALFORGE AI with Docker Compose..."
	cd docker && docker-compose up -d
	@echo "✅ METALFORGE AI is running!"
	@echo "Access Ollama WebUI at: http://localhost:3000"

stop-docker:
	@echo "Stopping METALFORGE AI Docker services..."
	cd docker && docker-compose down
	@echo "✅ Services stopped!"

# Documentation targets
docs:
	@echo "Generating documentation..."
	sphinx-build -b html docs/ docs/_build/html
	@echo "✅ Documentation generated!"

docs-serve:
	@echo "Serving documentation..."
	cd docs/_build/html && python -m http.server 8000
	@echo "📖 Documentation available at: http://localhost:8000"

# Cleanup targets
clean:
	@echo "Cleaning build artifacts..."
	find . -type f -name "*.pyc" -delete
	find . -type d -name "__pycache__" -delete
	find . -type d -name "*.egg-info" -exec rm -rf {} +
	rm -rf build/ dist/ .coverage htmlcov/
	rm -rf .pytest_cache/ .mypy_cache/
	@echo "✅ Cleanup complete!"

clean-all: clean
	@echo "Deep cleaning..."
	rm -rf metalforge_outputs/ cache/ workspace/
	docker system prune -f
	@echo "✅ Deep cleanup complete!"

# Release targets
build:
	@echo "Building distribution packages..."
	python setup.py sdist bdist_wheel
	@echo "✅ Build complete!"

release-test:
	@echo "Uploading to Test PyPI..."
	twine upload --repository testpypi dist/*
	@echo "✅ Test release complete!"

release:
	@echo "Uploading to PyPI..."
	twine upload dist/*
	@echo "✅ Release complete!"

# Development targets
dev-setup:
	@echo "Setting up development environment..."
	python -m venv venv
	source venv/bin/activate && make dev-install
	@echo "✅ Development environment ready!"

pre-commit:
	@echo "Running pre-commit hooks..."
	pre-commit run --all-files
	@echo "✅ Pre-commit checks complete!"

# Analysis targets
analyze:
	@echo "Running code analysis..."
	python -m metalforge --repo-url https://github.com/laravel/laravel --framework laravel --research-mode
	@echo "✅ Analysis complete!"

benchmark:
	@echo "Running performance benchmarks..."
	python scripts/benchmark.py
	@echo "✅ Benchmarks complete!"

# Monitoring targets
health-check:
	@echo "Performing health check..."
	python -c "import metalforge; print('✅ METALFORGE AI is healthy')"
	@echo "✅ Health check complete!"

version:
	@echo "METALFORGE AI Version Information:"
	@python -c "import metalforge; print(f'Version: {metalforge.__version__}')"
	@python -c "import metalforge; print(f'Author: {metalforge.__author__}')"

# Help target (detailed)
help-detailed:
	@echo "METALFORGE AI - Detailed Command Reference:"
	@echo ""
	@echo "INSTALLATION:"
	@echo "  install      - Production installation"
	@echo "  dev-install  - Development installation with extra dependencies"
	@echo "  dev-setup    - Complete development environment setup"
	@echo ""
	@echo "TESTING:"
	@echo "  test         - Full test suite with coverage"
	@echo "  test-fast    - Quick tests without coverage"
	@echo ""
	@echo "CODE QUALITY:"
	@echo "  lint         - Run flake8 and pylint"
	@echo "  format       - Format code with black and isort"
	@echo "  format-check - Check code formatting without changes"
	@echo "  pre-commit   - Run all pre-commit hooks"
	@echo ""
	@echo "SECURITY:"
	@echo "  security     - Run bandit and safety checks"
	@echo ""
	@echo "DOCKER:"
	@echo "  docker       - Build Docker image"
	@echo "  run-docker   - Start with Docker Compose"
	@echo "  stop-docker  - Stop Docker services"
	@echo ""
	@echo "DOCUMENTATION:"
	@echo "  docs         - Generate Sphinx documentation"
	@echo "  docs-serve   - Serve documentation locally"
	@echo ""
	@echo "MAINTENANCE:"
	@echo "  clean        - Clean build artifacts"
	@echo "  clean-all    - Deep clean including outputs"
	@echo "  health-check - Verify installation"
	@echo "  version      - Show version information"
	@echo ""
	@echo "RELEASE:"
	@echo "  build        - Build distribution packages"
	@echo "  release-test - Upload to Test PyPI"
	@echo "  release      - Upload to PyPI"
	@echo ""