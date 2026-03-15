# 🛡️ RansomShield: Active Endpoint Defense & Honeypot Simulator

![Java](https://img.shields.io/badge/Java-17+-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey?style=for-the-badge)
![Security](https://img.shields.io/badge/Domain-Cybersecurity%20%2F%20EDR-red?style=for-the-badge)
![Framework](https://img.shields.io/badge/GUI-Java%20Swing-blue?style=for-the-badge)

## 📌 What is RansomShield?
RansomShield is a Java-based **Endpoint Detection and Response (EDR)** simulator. 

**The Problem:** Traditional antivirus software looks for known virus signatures. But what if a brand new Ransomware attacks your system? It will start encrypting your files before the antivirus even recognizes it.
**The Solution (Honeypot Strategy):** RansomShield acts like a trap. It automatically creates hidden "Decoy" or "Honeypot" files in your important folders. Since a normal user never touches these hidden files, any modification or deletion of these files is a 100% confirmed malicious attack. RansomShield detects this in milliseconds, locks down the system, and alerts the user.

---

## ✨ Core Features
* **🍯 Smart Decoy Deployment:** Automatically generates hidden `.txt` and `.bin` honeypot files in a target directory.
* **⚡ Zero-Latency Monitoring:** Watches the file system in real-time without consuming high CPU resources.
* **🛑 Active Threat Neutralization:** If a new malicious script (`.exe`, `.sh`, `.bat`) drops into the folder during an attack, RansomShield instantly revokes its execution permissions.
* **📊 Threat Intelligence Dashboard:** A dark-themed GUI that pops up a detailed incident report (Victim file, Action taken, Suspected Malware) upon a breach.
* **💀 Emergency Kill Switch:** A hardware-style software interrupt button that instantly kills the application process in case of an OS-level deadlock.

---

## 🧠 Java Concepts & Architecture (Under the Hood)
This project is built using advanced Core Java concepts, making it a perfect demonstration of robust software engineering:

### 1. Object-Oriented Programming (OOP)
* **Abstraction & Inheritance:** Uses an abstract base class `DecoyFile`. Different types of honeypots like `TextDecoy` and `BinaryDecoy` inherit from it and use **Method Overriding** to generate their specific fake data.
* **Interfaces:** Implements a `Monitorable` interface to ensure all decoy files have a standard `checkIntegrity()` method.

### 2. Design Patterns
* **Observer Pattern:** Used to decouple the backend from the frontend. The `FileWatcher` acts as the *Subject*. When a file is attacked, it notifies the `AlertManager` and the `DashboardFrame` (*Observers*) to instantly change the UI color to RED.
* **Singleton Pattern:** The `AlertManager` ensures only one instance manages all system alerts to prevent duplicate pop-ups.

### 3. Multithreading & Concurrency
* **Preventing Deadlocks:** The Swing GUI runs on the **Event Dispatch Thread (EDT)**. To prevent the app from freezing during infinite file monitoring, the `java.nio.file.WatchService` is isolated and runs entirely on a separate **Background Thread**.
* Safe UI updates are performed using `SwingUtilities.invokeLater()`.

### 4. Advanced File Handling & I/O (Unit 5)
* Uses **Byte-Oriented Streams** (`FileOutputStream`) and **Character-Oriented Streams** (`FileWriter`) to physically write the decoy files to the disk.
* Uses OS-level `java.io.File` methods to actively change file attributes (e.g., `setExecutable(false)` to block malware).

### 5. Exception Handling & Lambdas
* **Custom Exceptions:** Throws a user-defined `SecurityBreachException` when a honeypot file is tampered with, ensuring clean error propagation.
* **Lambda Expressions:** Used extensively in GUI ActionListeners to keep the code clean and functional.

---

## 🚀 How to Run & Test the Project

### Prerequisites
* Java Development Kit (JDK) 17 or higher installed.
* Maven installed for building the project.

### Installation
1. Clone the repository:
   ```bash
   git clone [https://github.com/vebhavsh/RansomShield.git](https://github.com/vebhavsh/RansomShield.git)
