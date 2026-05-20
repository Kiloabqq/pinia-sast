# Pinia SAST Engine 🛡️🍍

A high-performance, sound, and comprehensive **Static Application Security Testing (SAST)** engine built for **Vue Pinia State Stores**. 

This engine is equipped with an abstract interpreter capable of parsing both **Options API** and **Setup API** stores, building linearized Control Flow Graphs (CFG), and running fixpoint computations over a monotonic taint-analysis lattice to identify sensitive data leaks and injections.

---

## ✨ Key Features

- 🔄 **Dual API Parsing Support**: Analyzes both classic Pinia **Options API** stores (with `state`, `getters`, and `actions`) and modern **Setup API** stores (using `ref`, `computed`, functions, and reactive object returns).
- 📊 **Monotonic Lattice Join Framework**: Models taint tracking rigorously using `TaintValue` joins and least-upper-bound bounds to avoid analysis divergence.
- ➰ **Loop Widening & Convergence Checks**: Tracks iterative state changes and exits automatically when analysis reaches stable convergence (avoiding infinite loops in circular assignments).
- 🧬 **Data Lineage Tracking**: Tracks exact flow origins (e.g., `rawInput`) to map out precisely how untrusted parameters flow into state fields.
- 🚰 **Built-in Security Sinks**:
  - `eval` / `Function` (Dynamic execution vulnerability)
  - `fetch` / `axios` / `XMLHttpRequest` (Server-Side Request Forgery / Leakage)
  - DOM/Redirect sinks (Cross-Site Scripting / Open Redirects)
- 💎 **Premium Interactive HTML Reports**: Generates responsive, glassmorphic HTML security reports with built-in search/filtering, detail inspection panels, and a live **Staging & Dev Testing Command Generator** to copy commands directly.

---

## 🚀 Quick Start & Installation

Ensure you have Python 3.8+ installed on your machine.

### 1. Install Dependencies
You can install the dependencies directly via `requirements.txt`:
```bash
pip install -r requirements.txt
```

### 2. Install the Package Locally
To install the tool globally as a CLI command (`pinia-sast`), install it in editable development mode:
```bash
pip install -e .
```
*(On Windows, you can invoke this via `py -3 -m pip install -e .`)*

Once installed, the CLI tool `pinia-sast` will be available in your system path!

---

## 🛠️ CLI Usage Guide

To run a security scan over a directory containing your Vue components or Pinia store files:

```bash
pinia-sast --path <TARGET_DIRECTORY_OR_FILE> --output security-report.html
```

### Command Line Arguments
| Argument | Short | Description | Default |
|:---|:---|:---|:---|
| `--path` | `-p` | Path to the directory or individual file to scan | `.` (Current Dir) |
| `--output` | `-o` | Filename/path to save the interactive HTML security report | `pinia-security-report.html` |

---

## 🧪 Running Verification Tests

To verify that the abstract interpreter, taint lattice, and E2E directory scanners are fully operational:

```bash
py -3 test_harness.py
```

This harness executes:
1. **Low-level AST Injection**: Feeds mock AST nodes through the interpreter and validates that state variables resolve correctly to `Tainted` carrying `{"rawInput"}` data lineage.
2. **E2E Directory Scan**: Creates live dummy files representing Options and Setup stores, scans them, and asserts that both the `eval` dynamic execution sink and the `fetch` SSRF sink are identified and flagged.

---

## 💻 Deploying & Pushing to GitHub

To store this utility in your personal GitHub account and enable collaboration, follow these step-by-step instructions.

### Step 1: Initialize Git Repository
Open your terminal in the project directory (`c:\Users\Neo\Downloads\pinia`) and initialize Git:
```bash
git init
```

### Step 2: Configure a `.gitignore` (Recommended)
Add a `.gitignore` to prevent committing build caches, environment folders, or local temporary artifacts:
```bash
# Byte-compiled / optimized / DLL files
__pycache__/
*.py[cod]
*$py.class

# Distribution / packaging
build/
develop-eggs/
dist/
downloads/
eggs/
.eggs/
lib/
lib64/
parts/
sdist/
var/
wheels/
share/python-wheels/
*.egg-info/
.installed.cfg
*.egg

# Reports & Temp Files
pinia-security-report.html
temp_test_src/
```

### Step 3: Stage and Commit the Files
Stage all your files and create your first local commit:
```bash
git add .
git commit -m "feat: initial release of Pinia SAST static analyzer"
```

### Step 4: Create a New GitHub Repository
1. Go to your [GitHub Homepage](https://github.com/) and click **New** (or go to `https://github.com/new`).
2. Set the repository name to `pinia-sast`.
3. Set visibility to either **Public** or **Private**.
4. **Important**: Do *not* initialize the repository with a README, `.gitignore`, or License (since you are uploading an existing repository).
5. Click **Create repository**.
6. Copy the repository URL (e.g., `https://github.com/YOUR_USERNAME/pinia-sast.git`).

### Step 5: Link Local Repo to GitHub and Push
In your local terminal, add the remote URL and push to the `main` branch:
```bash
# Rename the default branch to 'main'
git branch -M main

# Link the local repository to your remote GitHub repo
git remote add origin https://github.com/YOUR_USERNAME/pinia-sast.git

# Push your changes to GitHub
git push -u origin main
```

---

## 🛡️ CI/CD Integration (GitHub Actions)

To automatically scan Pinia stores for security leaks on every Pull Request or push to your repository, you can add a GitHub Actions workflow.

Create a file named `.github/workflows/sast-scan.yml` in your repository:

```yaml
name: Pinia SAST Security Scan

on:
  push:
    branches: [ "main" ]
  pull_request:
    branches: [ "main" ]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install Dependencies
        run: |
          python -m pip install --upgrade pip
          pip install .

      - name: Run Pinia Security Scanner
        run: |
          pinia-sast --path . --output report.html

      - name: Upload Security Report
        uses: actions/upload-artifact@v4
        with:
          name: pinia-security-report
          path: report.html
```

This workflow will run automatically in GitHub, scan all store files in the commit, and upload the gorgeous interactive security report artifact for you to view in your pipeline!

---

## 📄 License

This project is licensed under the **MIT License** - see the [LICENSE](file:///c:/Users/Neo/Downloads/pinia/LICENSE) file for details.

