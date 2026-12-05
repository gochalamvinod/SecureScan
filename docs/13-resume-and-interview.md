# 13. Resume and Interview Preparation

## Resume bullet (adapt after implementation)
"Built SecureScan, a file security scanning platform using Java 21, Spring Boot, React, PostgreSQL, and ClamAV. Implemented secure file intake, SHA-256 fingerprinting, asynchronous scan orchestration, scan history, and role-based access controls, with explicit handling for scanner failures and quarantined uploads."

Only claim features you actually implement and test.

## 60-second explanation
"SecureScan is a defensive file-scanning platform. A user uploads a file through a React interface. The Spring Boot API validates the request, stores the file in private quarantine using a generated identifier, and calculates its SHA-256 hash. It creates a scan job and processes it asynchronously through ClamAV. The result, engine version, scan time, and status are stored in PostgreSQL. The user can track the scan and view the report. An important design decision is that scanner errors are never treated as clean, and the platform does not claim that a clean scan guarantees safety."

## Interview questions to prepare
1. Why use SHA-256? What does a hash prove and not prove?
2. Why store uploads outside the web root?
3. Why use asynchronous processing?
4. What happens if the scanner is unavailable?
5. How do you prevent path traversal?
6. Why is MIME type validation insufficient?
7. How do you avoid loading large files into heap memory?
8. How do you handle a database transaction plus filesystem write?
9. How do you prevent one user from accessing another user's scan?
10. What does a clean antivirus result actually mean?
11. How would you scale scanning workers?
12. Why use a queue and an outbox pattern?
13. How do you handle encrypted archives and archive bombs?
14. How do you keep antivirus signatures current?
15. What metrics would you monitor in production?

## Demo script
1. Log in.
2. Upload a benign test document.
3. Show queued -> scanning -> completed state.
4. Show SHA-256 and engine metadata.
5. Run a controlled EICAR integration test in local development.
6. Show scan history and a scanner-unavailable error case.
7. Explain quarantine, retention, and limitations.
