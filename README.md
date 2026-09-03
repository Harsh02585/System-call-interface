# 🔐 SecureCall — User-Friendly System Call Interface

SecureCall is a **web-based System Call Interface** designed to demonstrate how operating-system system calls can be executed and monitored through a user-friendly interface.

The project focuses on **authentication, role-based access control, system call execution, security checks, and real-time audit logging**. It provides an interactive console where users can authenticate, execute different system calls, upload files, and monitor successful or denied operations.

## ✨ Features

* 🔐 **Authentication System**

  * User login with username, password, and role
  * SHA-256 password hashing
  * Session token generation
  * Automatic session expiry

* 🛡️ **Role-Based Access Control**

  * Admin
  * Developer
  * Guest
  * Different system-call permissions for each role

* ⚡ **System Call Executor**

  * `open()`
  * `read()`
  * `write()`
  * `close()`
  * `fork()`
  * `exec()`
  * `kill()`
  * `socket()`
  * `mmap()`
  * `chmod()`

* 📋 **Real-Time Audit Logs**

  * Timestamp
  * Username
  * Role
  * System call
  * Arguments
  * PID
  * Status
  * Filter logs by success, denied, or warning
  * Export logs as CSV

* 🚨 **Security Controls**

  * Permission checks
  * Protected system path detection
  * Failed-login protection
  * Temporary account lockout
  * Security auditing

* 📁 **File Upload Support**

  * Upload files through the interface
  * Display file information
  * Read uploaded file content
  * Maintain recently accessed files

* 📊 **System Statistics**

  * Total system calls
  * Successful calls
  * Denied/blocked calls
  * Active users

* 👥 **User Management**

  * Admin can create new users
  * Assign roles to users
  * Change passwords

---

## 🛠️ Technologies Used

* **HTML5**
* **CSS3**
* **JavaScript**
* **Web Crypto API**
* **LocalStorage**
* Responsive Web Design
* Google Fonts:

  * Syne
  * JetBrains Mono

The interface uses a dark, terminal-inspired design with responsive layouts for different screen sizes.

---

## 🔑 Demo Credentials

| Username | Password   | Role      |
| -------- | ---------- | --------- |
| `admin`  | `admin123` | Admin     |
| `dev`    | `dev456`   | Developer |
| `guest`  | `guest789` | Guest     |

> ⚠️ These credentials are for demonstration purposes only.

The application stores passwords as SHA-256 hashes rather than plain-text passwords.

---

## 🔒 Permission Model

| System Call | Admin | Developer | Guest |
| ----------- | :---: | :-------: | :---: |
| `open()`    |   ✅   |     ✅     |   ✅   |
| `read()`    |   ✅   |     ✅     |   ✅   |
| `write()`   |   ✅   |     ✅     |   ❌   |
| `close()`   |   ✅   |     ✅     |   ❌   |
| `fork()`    |   ✅   |     ✅     |   ❌   |
| `exec()`    |   ✅   |     ❌     |   ❌   |
| `kill()`    |   ✅   |     ❌     |   ❌   |
| `socket()`  |   ✅   |     ✅     |   ❌   |
| `mmap()`    |   ✅   |     ✅     |   ❌   |
| `chmod()`   |   ✅   |     ❌     |   ❌   |

The permissions are enforced in the JavaScript application before a system call operation is processed.

---

## 🚀 Getting Started

### 1. Clone the Repository

```bash
git clone https://github.com/your-username/SecureCall.git
```

### 2. Open the Project

Navigate to the project directory:

```bash
cd SecureCall
```

### 3. Run the Project

Since SecureCall is a front-end web application, you can open:

```text
index.html
```

directly in your browser.

For the best development experience, use **VS Code with Live Server**.

---

## 📂 Project Structure

```text
SecureCall/
│
├── index.html
├── style.css
├── app.js
└── README.md
```

### `index.html`

Contains the complete structure of the SecureCall interface, including the navigation bar, authentication panel, system call console, audit logs, statistics, and documentation.

### `style.css`

Contains the complete visual design, responsive layout, terminal-style interface, cards, panels, forms, logs, and system-call documentation styling.

### `app.js`

Handles authentication, authorization, system-call execution, file uploads, session management, security checks, logging, statistics, and user management.

---

## 🧠 Security Implementation

SecureCall implements several security concepts:

### Password Hashing

Passwords are processed using the browser's **Web Crypto API** and SHA-256 before being stored.

### Login Protection

Users are given a maximum of **3 failed login attempts**. After the limit is reached, the account is temporarily locked for **30 seconds**.

### Authorization

Each user role has a predefined list of permitted system calls. Unauthorized calls are blocked and recorded in the audit log.

### Protected Paths

Access to sensitive paths such as `/etc/shadow`, `/etc/passwd`, `/root/`, `/boot/`, and protected system directories is restricted for non-admin users.

---

## 🎯 Project Objectives

The main objectives of SecureCall are:

* Understand the concept of **Operating System System Calls**
* Demonstrate **authentication and authorization**
* Implement **role-based access control**
* Demonstrate system-call permission checking
* Maintain detailed **audit logs**
* Understand basic OS security concepts
* Provide an interactive and user-friendly learning environment

---

## 📚 System Call Documentation

The application also provides built-in documentation explaining system calls such as:

* `open()`
* `read()`
* `write()`
* `fork()`
* `exec()`
* `kill()`

along with their signatures and permission requirements.

---

## 📈 Future Enhancements

* Connect the interface to actual Linux system calls
* Add a backend API
* Add database support
* Implement JWT-based authentication
* Add administrator dashboard
* Add advanced threat detection
* Add graphical system-call analytics
* Deploy the application online
* Add automated security testing

---

## 👨‍💻 Author

**Harsh Kumar Mishra**

B.Tech Computer Science & Engineering
Lovely Professional University

---

## ⭐ Acknowledgement

This project was developed as an **Operating Systems project** to demonstrate system calls, authentication, authorization, and OS security concepts through an interactive web interface.

---

## 📄 License

This project is intended for **educational and academic purposes**.
