namespace MailGuard.Core.Models;

public class AnalysisResult
{
   public string Title { get; set; } = string.Empty;

   public string Description { get; set; } = string.Empty;

   public string RiskLevel { get; set; } = "Low";

   public int Score { get; set; }
}