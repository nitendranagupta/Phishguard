# AI Phishing Detection Platform - 2 Minute Video Script

---

## INTRO (0:00 - 0:15)

**[Screen: Title card with project name]**

"Every day, millions of people fall victim to phishing attacks — fake websites and scam emails designed to steal your credentials and personal data. Today, I'll show you how I built an AI-powered platform that detects these threats in real-time."

---

## PROBLEM STATEMENT (0:15 - 0:30)

**[Screen: Show examples of phishing URLs]**

"Attackers create convincing fake login pages like paypal-secure-login.xyz instead of paypal.com. Most users can't tell the difference. My platform automatically identifies these threats before they cause harm."

---

## ARCHITECTURE OVERVIEW (0:30 - 0:50)

**[Screen: Architecture diagram]**

"The system uses a full-stack architecture:

- **Frontend**: Next.js with Tailwind CSS for a modern, responsive dashboard
- **Backend**: FastAPI Python server handling all the heavy lifting
- **Database**: PostgreSQL for persistent storage, Redis for caching
- **AI & Security**: Integration with VirusTotal, Google Safe Browsing, and Gemini AI"

---

## HOW IT WORKS (0:50 - 1:20)

**[Screen: Screen recording of the app]**

"Here's the workflow:

1. **User enters a URL or pastes suspicious email content**

2. **The backend runs multiple checks simultaneously**:
   - VirusTotal checks if the URL is blacklisted
   - Google Safe Browsing verifies against known threats
   - Domain age analysis detects newly created suspicious sites
   - Pattern matching identifies phishing keywords

3. **Risk Scoring Engine** combines all signals into a single score:
   - 0-30: Safe
   - 31-60: Suspicious  
   - 61-100: Phishing

4. **AI Classification** using Gemini provides human-readable explanations of why something is flagged"

---

## KEY FEATURES DEMO (1:20 - 1:45)

**[Screen: Live demo of features]**

"The platform includes:

- **JWT Authentication** with role-based access control
- **URL Scanner** analyzing multiple threat indicators
- **Email Analyzer** detecting credential harvesting and scam patterns
- **Dashboard** with real-time analytics and charts
- **Report Generation** for security documentation"

---

## TECH STACK & CLOSING (1:45 - 2:00)

**[Screen: Tech stack logos]**

"Built with production-grade technologies: FastAPI, Next.js, PostgreSQL, Redis, Docker, and integrated with industry-standard security APIs.

This project demonstrates expertise in cybersecurity, AI integration, full-stack development, and API design — making it ideal for both internship portfolios and real-world deployment.

Thank you for watching!"

---

## PRODUCTION NOTES

### Visual Assets Needed:
1. Title card with project name
2. Architecture diagram (use the one from desc.txt)
3. Screen recording of the application
4. Tech stack logos
5. Example phishing URL comparisons

### Audio:
- Background music: Subtle, tech-inspired (low volume)
- Voiceover: Clear, confident pace

### Timing:
- Total duration: 2:00
- Word count: ~280 words
- Speaking pace: ~140 words/minute

### Recording Tips:
- Use screen recording software (OBS, Camtasia)
- Show actual application in action
- Highlight the risk score visualization
- Demonstrate both URL and email scanning
