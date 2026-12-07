using System.Net;
using System.Net.Mail;
using MailGuard.Core.Models;
using Org.BouncyCastle.Pqc.Crypto.Lms;

namespace MailGuard.Core.Analyzers;

/// <summary>
/// Analyzes sender domains and identifies suspicious indicators, like ip adress instead of domain.
/// </summary>
/// 
public class DomainAnalyzer
{
   //extracting domain from Email address.

   private string? ExtractDomain(string sender)
   {
      if (string.IsNullOrWhiteSpace(sender))
      {
         return null;
      }

      try
      {
         var address = new MailAddress(sender);
         return address.Host.ToLowerInvariant();
      }
      catch (FormatException)
      {
         return null;
      }
   }

   //analyzes the sender domain.
   public List<AnalysisResult> Analyze(EmailMessage email)
   {
      var results = new List<AnalysisResult>();
      string? domain = ExtractDomain(email.From);

      if (domain == null)
      {
         results.Add(new AnalysisResult
         {
            Title = "Invalid sender domain",
            Description = "The sender domain is missing or could not be extracted.",
            RiskLevel = "Medium",
            Score = 20
         });
         return results;
      }

      string normalizedDomain = domain.Trim('[', ']');

      if (IPAddress.TryParse(normalizedDomain, out _))
      {
         results.Add(new AnalysisResult
         {
            Title = "IP address used as sender domain",
            Description = $"The sender uses an IP address instead of a regular domain: {normalizedDomain}.",
            RiskLevel = "Medium",
            Score = 20
         });

      }
      return results;
   }

}