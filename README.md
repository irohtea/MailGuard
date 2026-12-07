# MailGuard

A local email analysis tool that checks `.eml` files for potentially suspicious characteristics.

## Requirements

- .NET 10 SDK

## How to Run

1. Clone the repository:

   ```bash
   git clone https://github.com/irohtea/MailGuard.git
   cd MailGuard
   ```

2. Build the project:

   ```bash
   dotnet build
   ```

3. Run the application:

   ```bash
   dotnet run --project MailGuard.CLI
   ```

4. When prompted, enter the path to an `.eml` file.

## Current Features

- Extracts email headers, including From, Reply-To, Return-Path and Received.
- Analyzes sender addresses and domains.
- Extracts URLs from plain text and HTML email content.
- Detects IP addresses used in URLs.
- Detects known URL shorteners.
- Extracts attachment filenames.

## Notes

- The application currently runs in the console.
- It does not open links or execute attachments.
- A complete phishing risk assessment is not implemented yet.
- The analysis logic is separated from the CLI, making it possible to add a web interface later.
