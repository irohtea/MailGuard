using MailGuard.Core.Analyzers;
using MailGuard.Core.Parser;


Console.WriteLine("=============");
Console.WriteLine("Welcome to MailGuard");
Console.WriteLine("=============");

Console.WriteLine();

Console.WriteLine("Enter path to Eml file:");

string filePath = Console.ReadLine();

if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
{
   Console.WriteLine("Error: File not found.");
   return;
}

var parser = new EmailParser();

var email = parser.Parse(filePath);

Console.WriteLine();
Console.WriteLine("========== EMAIL INFORMATION ==========");

Console.WriteLine($"Subject: {email.Subject}");
Console.WriteLine($"From: {email.From}");
Console.WriteLine($"To: {email.To}");
Console.WriteLine($"Reply-To: {email.ReplyTo}");
Console.WriteLine($"Message-ID: {email.MessageId}");

Console.WriteLine();
Console.WriteLine("========== SECURITY HEADERS ==========");

Console.WriteLine("\nFrom:");
foreach (var header in email.SecurityHeaders.From)
{
   Console.WriteLine($"- {header}");
}

Console.WriteLine("\nReply-To:");
foreach (var header in email.SecurityHeaders.ReplyTo)
{
   Console.WriteLine($"- {header}");
}

Console.WriteLine("\nReturn-Path:");
foreach (var header in email.SecurityHeaders.ReturnPath)
{
   Console.WriteLine($"- {header}");
}

Console.WriteLine("\nReceived:");
foreach (var header in email.SecurityHeaders.Received)
{
   Console.WriteLine($"- {header}");
}

Console.WriteLine("\nReceived-SPF:");
foreach (var header in email.SecurityHeaders.ReceivedSpf)
{
   Console.WriteLine($"- {header}");
}

Console.WriteLine("\nAuthentication-Results:");
foreach (var header in email.SecurityHeaders.AuthenticationResults)
{
   Console.WriteLine($"- {header}");
}

Console.WriteLine("\nDKIM-Signature:");
foreach (var header in email.SecurityHeaders.DkimSignature)
{
   Console.WriteLine($"- {header}");
}

Console.WriteLine();
Console.WriteLine("Attachments:");

foreach (var attachment in email.Attachments)
{
   Console.WriteLine($"- {attachment}");
}


// Analyze the sender information.
var senderAnalyzer = new SenderAnalyzer();
var analysisResults = senderAnalyzer.Analyze(email);
// Analyze the domain information.
var domainAnalyzer = new DomainAnalyzer();
var domainResults = domainAnalyzer.Analyze(email);
// Analyze the header information.
var headerAnalyzer = new HeaderAnalyzer();
var headerResults = headerAnalyzer.Analyze(email);
//extracted links
var urlExtractor = new UrlExtractor();
var extractedUrls = urlExtractor.Extract(email);
//Analyze links
var urlAnalyzer = new UrlAnalyzer();
var urlResults = urlAnalyzer.Analyze(extractedUrls);
// Display sender analysis results.
Console.WriteLine();
Console.WriteLine("========== SENDER ANALYSIS ==========");

if (analysisResults.Count == 0)
{
   Console.WriteLine("No suspicious sender indicators detected.");
}
else
{
   foreach (var result in analysisResults)
   {
      Console.WriteLine($"Title: {result.Title}");
      Console.WriteLine($"Description: {result.Description}");
      Console.WriteLine($"Risk level: {result.RiskLevel}");
      Console.WriteLine($"Risk score: {result.Score}");
      Console.WriteLine();
   }
}
Console.WriteLine();
Console.WriteLine("========== DOMAIN ANALYSIS ==========");

if (domainResults.Count == 0)
{
   Console.WriteLine("No suspicious domain indicators detected.");
}
else
{
   foreach (var result in domainResults)
   {
      Console.WriteLine($"Title: {result.Title}");
      Console.WriteLine($"Description: {result.Description}");
      Console.WriteLine($"Risk level: {result.RiskLevel}");
      Console.WriteLine($"Risk score: {result.Score}");
      Console.WriteLine();
   }
}

Console.WriteLine();
Console.WriteLine("========== HEADER ANALYSIS ==========");

if (headerResults.Count == 0)
{
   Console.WriteLine("No suspicious header indicators detected.");
}
else
{
   foreach (var result in headerResults)
   {
      Console.WriteLine($"Title: {result.Title}");
      Console.WriteLine($"Description: {result.Description}");
      Console.WriteLine($"Risk level: {result.RiskLevel}");
      Console.WriteLine($"Risk score: {result.Score}");
      Console.WriteLine();
   }
}

Console.WriteLine("\n=== URL ANALYSIS ===");

if (extractedUrls.Count == 0)
{
   Console.WriteLine("No links found in this email.");
}
else
{
   foreach (var url in extractedUrls)
   {
      Console.WriteLine($"Found URL: {url}");
   }
}
Console.WriteLine("\n=== URL SECURITY ANALYSIS ===");

if (urlResults.Count == 0)
{
   Console.WriteLine("No suspicious URL characteristics detected.");
}
else
{
   foreach (var result in urlResults)
   {
      Console.WriteLine($"[{result.RiskLevel}] {result.Title}");
      Console.WriteLine($"Description: {result.Description}");
      Console.WriteLine($"Score: {result.Score}");
      Console.WriteLine();
   }
}
Console.WriteLine();
Console.WriteLine("Email successfully parsed!");

