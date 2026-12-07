
using System.Net.Mail;
using MailGuard.Core.Models;

namespace MailGuard.Core.Analyzers;

/// <summary>
/// Analyzes email headers and identifies potentially suspicious indicators.
/// </summary>
public class HeaderAnalyzer
{
   //extracting domain from Email address.
   private string? ExtractDomain(string address)
   {
      if (string.IsNullOrWhiteSpace(address))
      {
         return null;
      }

      try
      {
         var mailAddress = new MailAddress(address);
         return mailAddress.Host.ToLowerInvariant();
      }
      catch (FormatException)
      {
         return null;
      }
   }

   // Analyzes the Return-Path header.
   private void AnalyzeReturnPath(
       EmailMessage email,
       List<AnalysisResult> results)
   {
      if (email.SecurityHeaders.ReturnPath.Count == 0)
      {
         return;
      }

      string returnPath = email.SecurityHeaders.ReturnPath[0];
      string? returnPathDomain = ExtractDomain(returnPath);
      string? senderDomain = ExtractDomain(email.From);

      if (returnPathDomain == null)
      {
         results.Add(new AnalysisResult
         {
            Title = "Invalid Return-Path",
            Description = "The Return-Path address could not be parsed.",
            RiskLevel = "Low",
            Score = 5
         });

         return;
      }

      if (senderDomain != null &&
          !string.Equals(
              senderDomain,
              returnPathDomain,
              StringComparison.OrdinalIgnoreCase))
      {
         results.Add(new AnalysisResult
         {
            Title = "From and Return-Path domain mismatch",
            Description = $"The sender domain is '{senderDomain}', but the Return-Path domain is '{returnPathDomain}'.",
            RiskLevel = "Low",
            Score = 5
         });
      }
   }

   // Checks whether the email contains a Message-ID.
   private void AnalyzeMessageId(
       EmailMessage email,
       List<AnalysisResult> results)
   {
      if (string.IsNullOrWhiteSpace(email.MessageId))
      {
         results.Add(new AnalysisResult
         {
            Title = "Missing Message-ID",
            Description = "The email does not contain a Message-ID header.",
            RiskLevel = "Low",
            Score = 5
         });
      }
   }

   // Analyzes the available email headers.
   public List<AnalysisResult> Analyze(EmailMessage email)
   {
      var results = new List<AnalysisResult>();

      AnalyzeReturnPath(email, results);
      AnalyzeMessageId(email, results);

      return results;
   }
}
