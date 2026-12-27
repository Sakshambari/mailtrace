# MailTrace AI — Complete User Guide

Welcome to **MailTrace AI**, your professional email analysis and forensic tool! This guide is written for complete beginners to help you understand exactly what this software does and how to use it step-by-step.

---

## 1. Introduction

### What is MailTrace AI?
MailTrace AI is a security software designed to scan and investigate suspicious emails. 

### What problem does it solve?
Every day, people receive phishing emails, fake invoices, and scams that look very real. It is often incredibly hard for a normal person to tell if an email is actually from "Microsoft Support" or from a hacker. 
MailTrace AI solves this by acting like a digital detective. You give it an email, and it rips it apart to check the invisible "headers", the links, the sender's reputation, and the actual text to tell you—with a simple score—whether the email is safe or dangerous.

---

## 2. Getting Started

### How to start using the website
To use the website, you simply need to open your web browser (like Chrome or Edge) and go to the link where the software is running. Since it is currently running locally on your computer, you navigate to:

👉 **[http://localhost:5173/](http://localhost:5173/)**

Once you open that link, you will immediately see the main dashboard. You don't need to log in or create an account to start scanning emails.

---

## 3. Dashboard Overview

When you open the website, you will see a sleek, dark-themed interface. Here is what everything does:

*   **Top Navigation Bar:** At the very top, you will see the MailTrace AI logo. To the right, there are two buttons:
    *   **New Analysis:** Clicking this brings you to the main page where you can scan a new email.
    *   **History:** Clicking this takes you to a page where you can see a list of emails you have scanned in the past.
*   **The Main Upload Area:** In the center of the screen, you will see a large box with a dashed border. This is where you put the email you want to scan.
*   **"Or paste raw email headers/source" Button:** Below the upload box, there is a small button that allows you to copy and paste text instead of uploading a file.

---

## 4. Step-by-Step Usage

### How to provide an email for analysis
There are two ways to give an email to MailTrace AI:

**Method A: Upload an `.eml` File (Recommended)**
1. Go to your email provider (like Gmail or Outlook).
2. Open the suspicious email.
3. Look for an option that says "Download message", "Export as .eml", or "View Original", and save the file to your computer. It will end in `.eml`.
4. Go to MailTrace AI.
5. Click the big dashed box that says "Click to browse", select the `.eml` file you downloaded, or simply drag the file from your computer and drop it into the box.
6. The software will instantly begin scanning it.

**Method B: Paste Raw Text**
1. If you can't download a file, you can view the "Original Source" or "Raw Headers" of the email in your email app.
2. Copy all of that text.
3. Go to MailTrace AI and click the **"Or paste raw email headers/source"** button.
4. A text box will appear. Paste your copied text into the box.
5. Click the **"Analyze"** button.

### How the email analysis process works
Once you provide the email, MailTrace AI sends it to the "Backend" (the brain of the software). The brain performs 5 major checks in the blink of an eye:
1.  **Header Analysis:** Checks if the email was secretly forwarded or delayed.
2.  **Authentication:** Checks the digital signatures (SPF, DKIM, DMARC) to see if the sender is spoofing their identity.
3.  **Content Analysis:** Uses AI to read the text and look for urgent, manipulative, or scammy words.
4.  **IP Intelligence:** Looks at the IP address the email was sent from to see if it came from a dangerous country or a known hacker network.
5.  **Domain Intelligence:** Looks at the sender's website domain to see if it's a lookalike (e.g., `micros0ft.com` instead of `microsoft.com`).

---

## 5. Understanding Analysis Results

After the loading spinner finishes, you will see the **Results Dashboard**. Here is exactly what every part means:

### The Overall Risk Score (0 - 100)
At the very top, you will see a large circle with a number inside it.
*   **0-39 (Green / Safe):** The email looks normal.
*   **40-69 (Yellow / Suspicious):** There are some weird things about the email. Be careful.
*   **70-100 (Red / Malicious):** The email is almost certainly a scam or hack. Do not click anything in it!

Next to the score, you will see a **Classification** (e.g., *Phishing*, *Benign*, *Fake Invoice*) so you know exactly what kind of attack it is.

### Authentication Checks
You will see three badges: **SPF**, **DKIM**, and **DMARC**.
*   These are digital ID cards for emails. 
*   If they say **PASS (Green)**, the sender is verified. 
*   If they say **FAIL (Red) or MISSING (Yellow)**, the sender might be faking their identity.

### Threat Breakdown (The Cards)
Below the score, you will see a grid of cards explaining *why* the email got its score:

1.  **Content Threat:** Shows the manipulative words the AI found (e.g., "urgent", "wire transfer", "password"). It tells you if the email is trying to pressure you.
2.  **Header Anomalies:** Shows if the email took a weird path through the internet to get to you.
3.  **Sender IP Intelligence:** Shows the location (Country/City) of the computer that sent the email. If the email claims to be from a local bank but the IP is from a foreign country, this card will turn red.
4.  **Domain Intelligence:** Shows if the sender's email address is trying to trick you by looking like a famous brand.

### How to Export or Save
*Currently, MailTrace AI automatically saves your results to its internal database, which you can view on the "History" page. There is not yet a button to download the report as a PDF, though that is a planned future upgrade.*

---

## 6. Advanced Features

MailTrace AI has "Advanced Features" built into the code that activate automatically if you provide it with API Keys (secret passwords that let the software talk to other companies).

1.  **True AI Intelligence (Gemini):** If you give the software a Google Gemini API key, it stops using basic word-matching and actually uses a massive AI to read the email like a human cybersecurity expert would.
2.  **Live Threat Feeds (VirusTotal):** If you give it a VirusTotal API key, it will actively search global hacker databases to see if the sender's domain has been reported by other victims around the world.
3.  **Live IP Location (ip-api):** The software automatically talks to `ip-api.com` in the background to get the exact real-world geographic location of the sender.

---

## 7. Common Problems and Solutions

**Problem: The History page says "Failed to load reports: Database not available."**
*   **Cause:** MailTrace AI uses a database called "Postgres" to save your history. If you don't have Postgres or Docker installed and running on your computer, it can't save.
*   **Solution:** You can completely ignore this! The software is designed to "degrade gracefully." This means the main email scanner will still work perfectly even if the history database is broken or turned off.

**Problem: I click "Analyze" and nothing happens, or it spins forever.**
*   **Cause:** The "Backend" (the brain) might not be running.
*   **Solution:** Make sure you ran the backend start command in your terminal (`uvicorn backend.main:app`).

---

## 8. Complete Example Workflow

Let's pretend you are a user named Sarah who just received an email claiming her Netflix account is suspended.

1.  **Sarah is suspicious.** She downloads the email from Gmail, saving it to her desktop as `netflix-warning.eml`.
2.  **She opens MailTrace AI** by going to `http://localhost:5173/` in her browser.
3.  **She uploads the file.** She drags `netflix-warning.eml` from her desktop and drops it into the dashed box on the website.
4.  **She waits 2 seconds.** A loading circle spins.
5.  **She reads the results.** 
    *   The overall score is **85 (Malicious)**. 
    *   The classification says **"Credential Harvesting"**.
    *   She looks at the **Authentication** badges. SPF and DKIM both say **FAIL**, meaning the sender is not actually Netflix.
    *   She looks at the **Domain** card. It says the email came from `netf1ix-support.com` (with a number '1'), which is a lookalike domain!
6.  **Conclusion:** Sarah safely deletes the email from her inbox, knowing for a fact it was a scam, all thanks to MailTrace AI.
