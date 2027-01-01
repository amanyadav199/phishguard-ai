# PhishGuard AI - Phishing Detection System

A machine learning web application that checks whether a URL is safe to open. The user pastes a link, and the system analyses it and classifies it as Safe, Suspicious or Phishing with a risk score, helping users avoid harmful links.

**Live Demo:** [phishguard-ai-qkdz.onrender.com](https://phishguard-ai-qkdz.onrender.com)

## Features
- Real-time URL analysis
- Safe, Suspicious or Phishing verdict
- Risk score from 0 to 100
- Analysis of URL structure, domain features and suspicious keywords
- Cloaking and favicon-clone detection
- Explainable dashboard
- Scan history
- Phishing simulator
- Simple and clean web interface
- Live deployment on Render

## Tech Stack
- **Machine Learning:** Python, Scikit-learn
- **Data Processing:** Pandas, NumPy
- **Backend:** Flask
- **Frontend:** HTML, CSS, JavaScript
- **Database:** SQLite
- **Deployment:** Render

## How It Works
1. The user pastes a URL into the web app
2. The system extracts features such as URL length, special characters, domain name and suspicious words
3. The trained machine learning model analyses these features
4. The verdict is shown with a risk score

## Project Structure
```
├── app.py             # Main Flask application
├── model.pkl          # Trained machine learning model
├── templates/         # HTML pages
├── static/            # CSS and JavaScript files
└── requirements.txt   # Python dependencies
```

## How to Run Locally
1. Clone the repository
   ```bash
   git clone https://github.com/amanyadav199/phishguard-ai.git
   ```
2. Go to the project folder
   ```bash
   cd phishguard-ai
   ```
3. Install dependencies
   ```bash
   pip install -r requirements.txt
   ```
4. Run the app
   ```bash
   python app.py
   ```
5. Open in your browser: http://127.0.0.1:5000

## Author
**Aman Yadav**
- **GitHub:** [github.com/amanyadav199](https://github.com/amanyadav199)
- **LinkedIn:** [linkedin.com/in/aman-yadav-220708443](https://www.linkedin.com/in/aman-yadav-220708443)
- **Email:** [yyadavaman19@gmail.com](mailto:yyadavaman19@gmail.com)

- ## Screenshots
![PhishGuard](image.png)
