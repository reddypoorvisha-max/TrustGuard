# TrustGuard – Smart Website Protection and Safer Website Recommendation System

**Browse Smart. Stay Safe.**

TrustGuard is a web security academic mini-project designed to help users identify potentially risky websites, analyse suspicious messages, scan downloaded files, and explore safer website alternatives.

The project combines a React-based dashboard, a FastAPI backend, and a Chrome browser extension to demonstrate different aspects of web safety and protection.

## Project Modules

### 1. BrowseSafe
- Analyse website URLs using heuristic-based checks.
- Display risk assessments and warning information.
- Help users understand potentially suspicious website addresses.

### 2. DownloadGuard
- Analyse downloaded files using file-related security checks.
- Generate SHA-256 file hashes.
- Display scan results and risk information.

### 3. AIGuard
- Analyse text messages for suspicious or scam-like patterns.
- Identify indicators such as unrealistic rewards and requests for money.
- Display risk scores and assessment results.

### 4. SmartShield
- Demonstrate background website protection through the Chrome extension.
- Display website protection status and warning information.
- Demonstrate safer website recommendations through category-based examples.

## Key Features

- Four integrated security modules.
- Multilingual user interface.
- English, Kannada, Hindi, and Telugu language support.
- React-based responsive dashboard.
- FastAPI backend integration.
- Chrome Manifest V3 extension.
- SQLite database.
- Security event and assessment history.
- Demonstration of safer website recommendations.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, TypeScript, Vite |
| Backend | Python, FastAPI |
| Database | SQLite |
| Browser Extension | Chrome Manifest V3, JavaScript |
| API Communication | REST API |
| Development Environment | Visual Studio Code |
| Version Control | Git and GitHub |

## Project Architecture

```text
TrustGuard/
│
├── backend/
│   ├── app/
│   ├── migrations/
│   ├── tests/
│   ├── requirements.txt
│   └── .env.example
│
├── frontend/
│   ├── public/
│   ├── src/
│   ├── package.json
│   └── .env.example
│
├── extension/
│   ├── background.js
│   ├── popup.html
│   ├── popup.js
│   ├── manifest.json
│   └── README.md
│
└── README.md
```

## Installation and Setup

### Prerequisites

- Python
- Node.js and npm
- Google Chrome
- Visual Studio Code
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/reddypoorvisha-max/TrustGuard.git
cd TrustGuard
```

### 2. Set Up the Backend

Create and activate a Python virtual environment if you do not already have one.

Install dependencies:

```bash
pip install -r backend/requirements.txt
```

Start the backend from the `backend` directory:

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

Backend address:

`http://127.0.0.1:8001`

### 3. Set Up the Frontend

Open another terminal:

```bash
cd frontend
npm install
npm run dev
```

Frontend address:

`http://localhost:5173`

### 4. Load the Chrome Extension

1. Open Google Chrome.
2. Visit `chrome://extensions/`.
3. Enable Developer mode.
4. Select **Load unpacked**.
5. Select the project's `extension` folder.
6. Pin TrustGuard to the Chrome toolbar.

## Important Demonstration Notes

- Website heuristic analysis and external threat-feed checks are separate functions.
- External threat intelligence depends on provider availability and configuration.
- The SmartShield category-based safer website recommendation is a simulated demonstration, not a live verification of the destination's security.
- Automatic blocking depends on supported, confirmed threat indicators and extension synchronization. Not every warning results in automatic blocking.
- TrustGuard is an academic demonstration project and does not guarantee complete protection against online threats.

## Academic Project

**Project Name:** TrustGuard  
**Project Type:** College Academic Mini-Project  
**Institution:** Sai Vidya Institute of Technology  
**Academic Year:** 2026–2027

## Future Enhancements

- Integration with additional trusted threat intelligence providers.
- Improved website risk assessment.
- Expanded safer website recommendation catalogue.
- Enhanced browser protection and notification features.
- Additional language support.
- Further security testing and performance improvements.

---

**TrustGuard – Browse Smart. Stay Safe.**