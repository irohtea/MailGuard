
using System.Net;
using System.Text.Json;
using MailGuard.Core.Models;


// Uri.TryCreate() attempts to parse a string as a URL.
// uri.Host extracts the domain name or IP address from the URL.
// IPAddress.TryParse() checks whether the host is a valid IP address.
// HashSet stores known URL shortener domains and allows efficient lookups.
// AnalysisResult is the existing model used to represent an analysis finding.


namespace MailGuard.Core.Analyzers;

/// <summary>
/// Analyzes extracted URLs for suspicious things.
/// </summary>
public class UrlAnalyzer
{
   /// Loads known URL shortener domains from a JSON file.
   private HashSet<string> LoadShortenerDomains()
   {
      string filePath = Path.Combine(
          AppContext.BaseDirectory,
          "Data",
          "url-shorteners.json"
      );

      if (!File.Exists(filePath))
      {
         return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      }

      string json = File.ReadAllText(filePath);

      // Deserialize the JSON file into a list of domain names.
      var domains = JsonSerializer.Deserialize<List<string>>(json);

      // Convert the list into a HashSet for efficient lookups.
      return new HashSet<string>(
          domains ?? new List<string>(),
          StringComparer.OrdinalIgnoreCase
      );
   }

   /// Analyzes a collection of URLs and returns security findings.
   public List<AnalysisResult> Analyze(List<string> urls)
   {
      var results = new List<AnalysisResult>();

      // Load known URL shortener domains from the JSON file.
      var shortenerDomains = LoadShortenerDomains();

      foreach (string url in urls)
      {
         // Uri.TryCreate() attempts to parse a string as a URL.
         if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
         {
            results.Add(new AnalysisResult
            {
               Title = "Invalid URL",
               Description = $"The URL could not be parsed: {url}",
               RiskLevel = "Medium",
               Score = 10
            });

            continue;
         }

         // uri.Host extracts the domain name or IP address from the URL.
         string host = uri.Host;

         // IPAddress.TryParse() checks whether the host is a valid IP address.
         if (IPAddress.TryParse(host, out _))
         {
            results.Add(new AnalysisResult
            {
               Title = "IP address used in URL",
               Description = $"The URL uses an IP address instead of a domain: {url}",
               RiskLevel = "Medium",
               Score = 20
            });
         }

         // HashSet checks whether the host belongs to a known URL shortener.
         if (shortenerDomains.Contains(host))
         {
            results.Add(new AnalysisResult
            {
               Title = "URL shortener detected",
               Description = $"The URL uses a known shortening service: {host}",
               RiskLevel = "Medium",
               Score = 15
            });
         }

         // Check for unusual characters in the extracted host.
         if (host.Contains('@') || host.Contains('\\'))
         {
            results.Add(new AnalysisResult
            {
               Title = "Suspicious characters in URL",
               Description = $"The URL contains unusual characters in its host: {host}",
               RiskLevel = "Medium",
               Score = 15
            });
         }
      }

      return results;
   }
}
