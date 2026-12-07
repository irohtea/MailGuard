
using System.Net.Mail;
using MailGuard.Core.Models;

namespace MailGuard.Core.Analyzers;

/// <summary>
/// Analyzes sender information and identifies potentially suspicious indicators.
/// </summary>
public class SenderAnalyzer
{
   /// <summary>
   /// Extracts a valid email address from a sender header.
   /// </summary>
   private string? ExtractEmailAddress(string address)
   {
      if (string.IsNullOrWhiteSpace(address))
      {
         return null;
      }

      try
      {
         var mailAddress = new MailAddress(address);
         return mailAddress.Address;
      }
      catch (FormatException)
      {
         return null;
      }
   }

   // xtracts the domain from an email address.
   private string? ExtractDomain(string address)
   {
      string? emailAddress = ExtractEmailAddress(address);

      if (emailAddress == null)
      {
         return null;
      }

      var mailAddress = new MailAddress(emailAddress);

      return mailAddress.Host.ToLowerInvariant();
   }

   // Analyzes the sender information of an email.

   public List<AnalysisResult> Analyze(EmailMessage email)
   {
      var results = new List<AnalysisResult>();

      // Extract the sender email address and domain.
      string? senderAddress = ExtractEmailAddress(email.From);
      string? senderDomain = ExtractDomain(email.From);

      // Report an invalid or missing sender address.
      if (senderAddress == null || senderDomain == null)
      {
         results.Add(new AnalysisResult
         {
            Title = "Invalid or missing sender address",
            Description = "The sender address is missing or could not be parsed.",
            RiskLevel = "Medium",
            Score = 20
         });

         return results;
      }

      // Check whether a Reply-To address is present.
      if (!string.IsNullOrWhiteSpace(email.ReplyTo))
      {
         string? replyToAddress = ExtractEmailAddress(email.ReplyTo);
         string? replyToDomain = ExtractDomain(email.ReplyTo);

         // Report an invalid Reply-To address.
         if (replyToAddress == null || replyToDomain == null)
         {
            results.Add(new AnalysisResult
            {
               Title = "Invalid Reply-To address",
               Description = "The Reply-To address could not be parsed.",
               RiskLevel = "Medium",
               Score = 20
            });
         }
         // Compare sender and reply domains.
         else if (!string.Equals(
             senderDomain,
             replyToDomain,
             StringComparison.OrdinalIgnoreCase))
         {
            results.Add(new AnalysisResult
            {
               Title = "Sender and Reply-To domain mismatch",
               Description = $"The sender domain is '{senderDomain}', but the Reply-To domain is '{replyToDomain}'.",
               RiskLevel = "Medium",
               Score = 20
            });
         }
      }

      return results;
   }
}
