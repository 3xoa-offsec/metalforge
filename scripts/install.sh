#!/bin/bash
# METALFORGE AI Installation Script
# Production-ready installation with dependency management

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
PYTHON_MIN_VERSION="3.8"
METALFORGE_DIR="$HOME/.metalforge"
VENV_DIR="$METALFORGE_DIR/venv"

# Functions
print_header() {
    echo -e "${BLUE}"
    echo "╔══════════════════════════════════════════════════════════════════════════════════════════════╗"
    echo "║                                                                                              ║"
    echo "║ ███╗   ███╗███████╗████████╗ █████╗ ██╗     ███████╗ ██████╗ ██████╗  ██████╗ ███████╗     ║"
    echo "║ ████╗ ████║██╔════╝╚══██╔══╝██╔══██╗██║     ██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝     ║"
    echo "║ ██╔████╔██║█████╗     ██║   ███████║██║     █████╗  ██║   ██║██████╔╝██║  ███╗█████╗       ║"
    echo "║ ██║╚██╔╝██║██╔══╝     ██║   ██╔══██║██║     ██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝       ║"
    echo "║ ██║ ╚═╝ ██║███████╗   ██║   ██║  ██║███████╗██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗     ║"
    echo "║ ╚═╝     ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝     ║"
    echo "║                                                                                              ║"
    echo "║                          METALFORGE AI INSTALLER                                            ║"
    echo "╚══════════════════════════════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

check_python() {
    log_info "Checking Python installation..."
    
    if ! command -v python3 &> /dev/null; then
        log_error "Python 3 is not installed. Please install Python 3.8 or higher."
        exit 1
    fi
    
    PYTHON_VERSION=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
    log_info "Found Python $PYTHON_VERSION"
    
    if ! python3 -c "import sys; exit(0 if sys.version_info >= (3, 8) else 1)"; then
        log_error "Python $PYTHON_MIN_VERSION or higher is required. Found: $PYTHON_VERSION"
        exit 1
    fi
}

check_git() {
    log_info "Checking Git installation..."
    
    if ! command -v git &> /dev/null; then
        log_error "Git is not installed. Please install Git first."
        exit 1
    fi
    
    log_info "Git is available"
}

install_metalforge() {
    log_info "Installing METALFORGE AI..."
    
    # Create installation directory
    mkdir -p "$METALFORGE_DIR"
    cd "$METALFORGE_DIR"
    
    # Clone repository if not exists
    if [ ! -d "metalforge-ai" ]; then
        log_info "Cloning METALFORGE AI repository..."
        git clone https://github.com/3xoa/metalforge-ai.git
    else
        log_info "Updating METALFORGE AI repository..."
        cd metalforge-ai
        git pull origin main
        cd ..
    fi
    
    # Create virtual environment
    log_info "Creating Python virtual environment..."
    python3 -m venv "$VENV_DIR"
    source "$VENV_DIR/bin/activate"
    
    # Upgrade pip
    log_info "Upgrading pip..."
    pip install --upgrade pip
    
    # Install METALFORGE AI
    log_info "Installing METALFORGE AI and dependencies..."
    cd metalforge-ai
    pip install -r requirements.txt
    pip install -e .
    
    log_info "METALFORGE AI installed successfully!"
}

setup_environment() {
    log_info "Setting up environment..."
    
    # Create .env file if not exists
    if [ ! -f "$METALFORGE_DIR/metalforge-ai/.env" ]; then
        log_info "Creating environment configuration..."
        cp "$METALFORGE_DIR/metalforge-ai/.env.example" "$METALFORGE_DIR/metalforge-ai/.env"
        log_warn "Please edit $METALFORGE_DIR/metalforge-ai/.env to configure your API keys"
    fi
    
    # Create shell alias
    SHELL_RC=""
    if [ -f "$HOME/.bashrc" ]; then
        SHELL_RC="$HOME/.bashrc"
    elif [ -f "$HOME/.zshrc" ]; then
        SHELL_RC="$HOME/.zshrc"
    fi
    
    if [ -n "$SHELL_RC" ]; then
        if ! grep -q "metalforge" "$SHELL_RC"; then
            log_info "Adding METALFORGE AI to shell configuration..."
            echo "" >> "$SHELL_RC"
            echo "# METALFORGE AI" >> "$SHELL_RC"
            echo "alias metalforge='source $VENV_DIR/bin/activate && metalforge'" >> "$SHELL_RC"
            echo "export METALFORGE_HOME=$METALFORGE_DIR/metalforge-ai" >> "$SHELL_RC"
            log_info "Added alias to $SHELL_RC"
        fi
    fi
}

install_ollama() {
    log_info "Would you like to install Ollama for local AI processing? (y/N)"
    read -r response
    
    if [[ "$response" =~ ^[Yy]$ ]]; then
        log_info "Installing Ollama..."
        
        if command -v curl &> /dev/null; then
            curl -fsSL https://ollama.ai/install.sh | sh
        else
            log_error "curl is required to install Ollama"
            return 1
        fi
        
        log_info "Starting Ollama service..."
        ollama serve &
        sleep 5
        
        log_info "Pulling recommended model (llama2)..."
        ollama pull llama2
        
        log_info "Ollama installed and configured successfully!"
    else
        log_info "Skipping Ollama installation. You can install it later from https://ollama.ai/"
    fi
}

verify_installation() {
    log_info "Verifying installation..."
    
    source "$VENV_DIR/bin/activate"
    
    if metalforge --help &> /dev/null; then
        log_info "✅ METALFORGE AI is working correctly!"
    else
        log_error "❌ Installation verification failed"
        exit 1
    fi
}

print_completion() {
    echo -e "${GREEN}"
    echo "╔══════════════════════════════════════════════════════════════════════════════════════════════╗"
    echo "║                                                                                              ║"
    echo "║                          🎉 INSTALLATION COMPLETE! 🎉                                       ║"
    echo "║                                                                                              ║"
    echo "║  METALFORGE AI has been successfully installed!                                              ║"
    echo "║                                                                                              ║"
    echo "║  Next steps:                                                                                 ║"
    echo "║  1. Configure your API keys in: $METALFORGE_DIR/metalforge-ai/.env"
    echo "║  2. Restart your terminal or run: source ~/.bashrc (or ~/.zshrc)                           ║"
    echo "║  3. Test the installation: metalforge --help                                                ║"
    echo "║                                                                                              ║"
    echo "║  Documentation: https://github.com/3xoa/metalforge-ai                                       ║"
    echo "║  Support: contact@metalforge.ai                                                             ║"
    echo "║                                                                                              ║"
    echo "╚══════════════════════════════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Main installation flow
main() {
    print_header
    
    log_info "Starting METALFORGE AI installation..."
    
    check_python
    check_git
    install_metalforge
    setup_environment
    install_ollama
    verify_installation
    
    print_completion
}

# Run main function
main "$@"