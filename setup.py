from setuptools import setup, find_packages

def read_readme():
    try:
        with open("README.md", "r", encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return ""

def read_requirements():
    try:
        with open("requirements.txt", "r", encoding="utf-8") as f:
            return [line.strip() for line in f 
                   if line.strip() and not line.startswith("#") 
                   and not line.startswith("--extra-index-url")]
    except FileNotFoundError:
        return [
            "rich",
            "click", 
            "pyfiglet",
            "gitpython",
            "pyyaml",
            "requests",
            "pathlib2",
            "google-generativeai",
            "transformers",
            "torch",
            "sentence-transformers",
        ]

setup(
    name="metalforge",
    version="1.0.0",
    author="3xoa",
    author_email="contact@metalforge.ai", 
    description="Autonomous Security Research Platform for PHP Applications",
    long_description=read_readme(),
    long_description_content_type="text/markdown",
    url="https://github.com/3xoa/metalforge-ai",
    packages=find_packages(),
    install_requires=read_requirements(),
    entry_points={
        "console_scripts": [
            "metalforge=metalforge.main:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Developers", 
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Software Development :: Testing",
    ],
    python_requires=">=3.8",
    include_package_data=True,
    package_data={
        "metalforge": [
            "knowledge/*.py",
            "plugins/*.py",
            "templates/*.txt",
        ],
    },
)