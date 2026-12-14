# FraudGuard
### Multi-Layer Fraud Detection & Security Analysis

FraudGuard is a web-based tool designed to help users identify potentially fraudulent messages, suspicious emails, unknown phone numbers, screenshots, and website links.

It provides a simple Streamlit interface where users can submit information, run an analysis, and review risk indicators to help make safer decisions.

---

## Table of Contents

1. Project Features
2. How to Use FraudGuard
3. Understanding Analysis Results
4. Important Security Guidelines
5. Requirements
6. Installing Dependencies
7. Running FraudGuard
8. Understanding the Run Command
9. Troubleshooting

---

# 1. Project Features

FraudGuard provides five analysis modules:

- **SMS Analysis:** Checks text messages for suspicious or scam-related content.
- **Email Analysis:** Examines email content for possible phishing and fraud indicators.
- **Phone Analysis:** Evaluates a phone number together with information about the caller or their message.
- **Screenshot Analysis:** Extracts text using OCR and can inspect QR-code or link information where supported.
- **Website Link Analysis:** Examines URLs for suspicious patterns and possible phishing indicators.

### Analysis Results

After submitting information, FraudGuard displays:

- Classification of the submitted information.
- Risk score, when available.
- Risk level.
- Analysis verdict.
- Progress indicator.
- Full analysis report.

---

# 2. How to Use FraudGuard

After launching FraudGuard, open the application in your browser. You will see five analysis tabs:

**Email | SMS | Number | Screenshot | Link**

Select the appropriate tab depending on what you want to investigate.

## 2.1 Email Analysis

Use this feature when you receive a suspicious email and want to check for possible phishing or fraud indicators.

**Steps:**

1. Open the **Email** tab.
2. Copy the suspicious email content.
3. Paste it into the large email text box.
4. If the email does not contain sender information, enter the sender's email address in the **From** field.
5. Enter the email subject in the **Subject** field if available.
6. Click **Analyze email**.
7. Wait for the analysis report.

**Information you can provide:**

| Field | What to enter |
|---|---|
| Email content | Full email text or raw email source |
| From | Sender's email address (optional) |
| Subject | Email subject (optional) |

**Example:**

A suspicious email claims that your bank account will be blocked unless you verify your account immediately.

Paste the email content into FraudGuard and click **Analyze email** to check for suspicious indicators.

**Tip:** Providing the complete raw email source, including its headers, can give the analysis more context. Plain email text can also be submitted.

## 2.2 SMS Analysis

Use this feature to examine suspicious SMS messages, including messages claiming to come from banks, delivery services, payment platforms, or government services.

**Steps:**

1. Open the **SMS** tab.
2. Copy the suspicious SMS message.
3. Paste it into the **SMS text** field.
4. Enter the sender ID or phone number if available.
5. Click **Analyze SMS**.
6. Review the analysis result.

**Information you can provide:**

| Field | What to enter |
|---|---|
| SMS text | Complete message received |
| Sender ID / Number | Sender name or phone number (optional) |

**Example:**

Message received:

"Your bank account will be suspended today. Click this link immediately to update your KYC details."

Paste this message into FraudGuard and analyze it.

**Tip:** Include the sender ID, such as a bank's SMS sender name, whenever available.

## 2.3 Phone Number Analysis

Use this feature when you receive a suspicious call or message from an unknown phone number.

**Steps:**

1. Open the **Number** tab.
2. Enter the phone number in the **Mobile number** field.
3. Describe what the caller said or what they requested.
4. Click **Analyze number**.
5. Review the analysis report.

**Information you can provide:**

| Field | What to enter |
|---|---|
| Mobile number | Suspicious phone number |
| Caller description | What the caller said or asked you to do |

**Example:**

A caller claims to be a bank employee and asks you to share an OTP to prevent your account from being blocked.

Enter the phone number and describe the conversation.

FraudGuard can evaluate the supplied information for suspicious indicators.

**Important:** A phone number alone cannot reliably identify its owner or establish whether it is fraudulent. Providing details about the caller's behaviour helps the analysis.

## 2.4 Screenshot Analysis

Use this feature when you receive a suspicious screenshot containing a message, payment request, QR code, or website link.

**Steps:**

1. Open the **Screenshot** tab.
2. Click the file upload area.
3. Select the screenshot from your computer.
4. Supported image formats include PNG, JPG, JPEG, and WEBP.
5. Click **Analyze screenshot**.
6. Review the uploaded image and analysis report.

**Example:**

You receive a screenshot claiming that you have won a prize and must scan a QR code to receive the money.

Upload the screenshot to FraudGuard and analyze it.

**Tip:** Use a clear, readable screenshot so that text extraction can work more effectively.

## 2.5 Website Link Analysis

Use this feature to examine suspicious website URLs before deciding whether to visit them.

**Steps:**

1. Open the **Link** tab.
2. Copy the suspicious website URL.
3. Paste it into the **URL** field.
4. Click **Analyze link**.
5. Review the risk score, classification, and full report.

**Example:**

You receive a message containing a link that appears to belong to a bank but has an unusual domain name.

Copy the URL and paste it into FraudGuard for analysis.

**Important:** FraudGuard analyzes the submitted URL without opening it. However, this analysis does not guarantee that a website is safe.

---

# 3. Understanding Analysis Results

After completing an analysis, FraudGuard displays the result on the screen.

The report contains several important elements.

| Result | Meaning |
|---|---|
| Classification | The application's overall classification of the submitted information |
| Risk Score | A numerical risk indicator out of 100, when available |
| Risk Level | The application's assigned risk category |
| Verdict | A short explanation of the analysis |
| Progress Bar | Visual representation of the risk score |
| Full Report | Detailed analysis information |

### Risk Level Categories

FraudGuard uses the following risk categories:

- **LOW:** Fewer suspicious indicators were identified.
- **MODERATE:** Some suspicious indicators were identified.
- **HIGH:** Multiple concerning indicators were identified.
- **CRITICAL:** Strong risk indicators were identified.
- **UNKNOWN:** The application could not determine a risk category.

**Understanding the Risk Score:**

The risk score is an indicator generated by the application's analysis logic. It should not be interpreted as a guaranteed probability of fraud.

A low score does not prove that something is safe, and a high score does not independently prove that something is fraudulent.

### Viewing the Full Report

To inspect more details:

1. Complete an analysis.
2. Scroll to the results section.
3. Find the **Full report** expandable section.
4. Click it to view the detailed analysis output.

---

# 4. Important Security Guidelines

FraudGuard is an educational and decision-support project. Its results should be used as an additional security reference, not as the only basis for making decisions.

Always follow these precautions:

- Never share OTPs, passwords, banking PINs, or recovery codes.
- Never provide confidential banking information to unknown callers.
- Do not click suspicious links simply because FraudGuard reports a low risk score.
- Verify banking and financial messages through official websites or applications.
- Contact organizations using their officially published contact information.
- Treat unexpected payment requests and urgent account-verification messages carefully.

---

# 5. Requirements

Before running FraudGuard, ensure that you have:

- Windows operating system.
- Python installed on your computer.
- FraudGuard project folder.
- Required Python packages.
- Internet access for installing Python packages, if necessary.

**Project locations used in this setup:**

| Component | Location |
|---|---|
| Python executable | `D:\python\python.exe` |
| Project folder | `D:\fraudguard\fraudguard` |
| Main application | `D:\fraudguard\fraudguard\app.py` |
| Requirements file | `D:\fraudguard\fraudguard\requirements.txt` |

These paths are specific to the current computer setup.

---

# 6. Install the Required Packages

Open **Command Prompt (CMD)** and run:

```cmd
D:\python\python.exe -m pip install -r D:\fraudguard\fraudguard\requirements.txt
```

This command installs the Python packages listed in the project's `requirements.txt` file.

If your requirements file is located elsewhere, update the file path accordingly.

---

# 7. Run FraudGuard

After installing the required packages, follow these steps:

1. Open **Command Prompt (CMD)**.
2. Copy the following command.
3. Paste it into CMD.
4. Press Enter.

```cmd
D:\python\python.exe -m streamlit run D:\fraudguard\fraudguard\app.py
```

Streamlit should start the application and display a local address in CMD, usually:

```text
http://localhost:8501
```

Open this address in your web browser.

Your FraudGuard application should now be accessible.

**Important:** Keep the CMD window open while using FraudGuard.

To stop the application, return to CMD and press:

`Ctrl + C`

---

# 8. Understanding the Run Command

The complete command is:

```cmd
D:\python\python.exe -m streamlit run D:\fraudguard\fraudguard\app.py
```

Each component has a specific purpose.

| Command Part | Meaning |
|---|---|
| `D:\python\python.exe` | Location of the Python executable |
| `-m` | Runs a Python module as a program |
| `streamlit` | The Streamlit package used to run the web application |
| `run` | Tells Streamlit to start an application |
| `D:\fraudguard\fraudguard\app.py` | Location of the main FraudGuard application file |

### Why Use Full Paths?

Full paths help Windows locate the Python executable and application file without depending on the current CMD directory or Windows PATH configuration.

If Python or FraudGuard is installed in a different location, update the paths accordingly.

---

# 9. Troubleshooting

## Problem 1: Python Cannot Be Found

Check whether this file exists:

```text
D:\python\python.exe
```

If Python is installed elsewhere, update the Python path in the commands.

## Problem 2: Application File Cannot Be Found

Check whether this file exists:

```text
D:\fraudguard\fraudguard\app.py
```

If your project is saved in another location, update the application path.

## Problem 3: Streamlit Is Not Installed

Run:

```cmd
D:\python\python.exe -m pip install streamlit
```

Then try launching FraudGuard again.

## Problem 4: A Required Python Package Is Missing

Run the dependency installation command again:

```cmd
D:\python\python.exe -m pip install -r D:\fraudguard\fraudguard\requirements.txt
```

If the problem continues, check the error message and confirm that the correct Python installation is being used.

## Problem 5: FraudGuard Is Not Opening in the Browser

Check the CMD window for the local Streamlit address.

Try opening:

```text
http://localhost:8501
```

Make sure the Streamlit process is still running.

---

# Start FraudGuard

**Copy and paste this command into CMD to launch the application:**

```cmd
D:\python\python.exe -m streamlit run D:\fraudguard\fraudguard\app.py
```

Once the application starts, open `http://localhost:8501` in your browser and select the analysis module you need.

---

### Project Note

FraudGuard is intended for educational use and preliminary fraud-risk assessment. Its findings depend on the information submitted and the detection logic available in the application. Always verify suspicious activity independently.