import React, { useState, useEffect } from "react";
import { ReportFeedback, SectionComment } from "../types";
import { Star, MessageSquare, Check, RefreshCw, ThumbsUp, Database, AlertCircle, BarChart3, Tag, Sparkles } from "lucide-react";

interface ReportFeedbackFormProps {
  reportTitle: string;
  caseId?: string;
  pipelineRunId?: string;
}

const REPORT_SECTIONS = [
  "Executive Summary",
  "Chronology & Timeline",
  "Technical Findings",
  "Conflict Reconciliations",
  "Security Gaps",
  "Recommendations",
  "Automated Validation"
];

export default function ReportFeedbackForm({
  reportTitle,
  caseId = "CAS-992112",
  pipelineRunId = "run_default"
}: ReportFeedbackFormProps) {
  // Ratings state: clarity, accuracy, and overall
  const [clarityRating, setClarityRating] = useState<number>(0);
  const [hoverClarity, setHoverClarity] = useState<number>(0);

  const [accuracyRating, setAccuracyRating] = useState<number>(0);
  const [hoverAccuracy, setHoverAccuracy] = useState<number>(0);

  const [generalComment, setGeneralComment] = useState("");
  
  // Section-specific comments map (sectionName -> commentText)
  const [activeSectionComments, setActiveSectionComments] = useState<Record<string, string>>({});
  const [expandedSections, setExpandedSections] = useState<Record<string, boolean>>({});

  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitSuccess, setSubmitSuccess] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Stored historical feedbacks for analytics display
  const [feedbacksList, setFeedbacksList] = useState<ReportFeedback[]>([]);
  const [isLoadingFeedbacks, setIsLoadingFeedbacks] = useState(false);

  const fetchFeedbackHistory = async () => {
    setIsLoadingFeedbacks(true);
    try {
      const res = await fetch("/api/feedback");
      if (res.ok) {
        const data = await res.json();
        setFeedbacksList(data);
      }
    } catch (err) {
      console.error("Failed to load feedback history:", err);
    } finally {
      setIsLoadingFeedbacks(false);
    }
  };

  useEffect(() => {
    fetchFeedbackHistory();
  }, [reportTitle, pipelineRunId]);

  const toggleSectionExpand = (section: string) => {
    setExpandedSections((prev) => ({ ...prev, [section]: !prev[section] }));
  };

  const handleSectionCommentChange = (section: string, text: string) => {
    setActiveSectionComments((prev) => ({ ...prev, [section]: text }));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (clarityRating === 0 || accuracyRating === 0) {
      setErrorMsg("Please rate both Clarity and Accuracy before submitting.");
      return;
    }

    setIsSubmitting(true);
    setErrorMsg(null);

    // Filter section comments that have text
    const sectionCommentsArray: SectionComment[] = Object.keys(activeSectionComments)
      .filter((key) => {
        const val = activeSectionComments[key];
        return typeof val === "string" && val.trim().length > 0;
      })
      .map((sectionName) => ({
        sectionName,
        comment: activeSectionComments[sectionName] as string
      }));

    const computedOverall = Math.round((clarityRating + accuracyRating) / 2);

    const payload = {
      reportTitle,
      caseId,
      pipelineRunId,
      rating: computedOverall,
      clarityRating,
      accuracyRating,
      generalComment,
      sectionComments: sectionCommentsArray
    };

    try {
      const res = await fetch("/api/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });

      if (res.ok) {
        setSubmitSuccess(true);
        // Reset state
        setClarityRating(0);
        setAccuracyRating(0);
        setGeneralComment("");
        setActiveSectionComments({});
        setExpandedSections({});
        // Reload feedback list
        fetchFeedbackHistory();
        setTimeout(() => setSubmitSuccess(false), 5000);
      } else {
        const errData = await res.json();
        setErrorMsg(errData.error || "Failed to submit feedback.");
      }
    } catch (err: any) {
      setErrorMsg(err.message || "Network error occurred.");
    } finally {
      setIsSubmitting(false);
    }
  };

  // Calculate aggregate statistics
  const avgClarity = feedbacksList.length > 0
    ? (feedbacksList.reduce((sum, f) => sum + (f.clarityRating || f.rating || 0), 0) / feedbacksList.length).toFixed(1)
    : "0.0";

  const avgAccuracy = feedbacksList.length > 0
    ? (feedbacksList.reduce((sum, f) => sum + (f.accuracyRating || f.rating || 0), 0) / feedbacksList.length).toFixed(1)
    : "0.0";

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden mt-6 shadow-sm" id="report-feedback-section">
      {/* Header with Case metadata & Pipeline Run identifier */}
      <div className="border-b border-slate-800 bg-slate-950 px-5 py-3.5 flex items-center justify-between flex-wrap gap-2">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-lg bg-sky-500/10 border border-sky-500/20 flex items-center justify-center text-sky-400">
            <Database size={15} />
          </div>
          <div>
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-100 flex items-center gap-1.5">
              Incident Report Quality & Clarity Feedback System
            </h4>
            <p className="text-[10px] text-slate-400">
              Evaluates clarity & accuracy for report: <strong className="text-slate-200">{reportTitle}</strong>
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-[10px] font-mono text-slate-400 bg-slate-900 border border-slate-800 px-2 py-0.5 rounded flex items-center gap-1">
            <Tag size={10} className="text-sky-400" />
            <span>Case: {caseId}</span>
          </span>
          <span className="text-[10px] font-mono text-sky-400 bg-sky-500/10 border border-sky-500/20 px-2 py-0.5 rounded flex items-center gap-1">
            <Sparkles size={10} />
            <span>Run ID: {pipelineRunId}</span>
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-slate-800">
        
        {/* Left Side: Submit Feedback Form (3 cols) */}
        <form onSubmit={handleSubmit} className="p-5 md:col-span-3 space-y-4">
          
          {/* Rating Section: Clarity & Accuracy dual star ratings */}
          <div className="bg-slate-950 p-4 rounded-xl border border-slate-850 space-y-3">
            <span className="text-[10px] font-extrabold text-slate-400 uppercase tracking-wider block font-mono">
              1. Quantitative Evaluation (Clarity & Accuracy)
            </span>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              
              {/* Clarity Rating */}
              <div className="space-y-1">
                <label className="text-xs font-bold text-slate-200 block">
                  Report Clarity & Structure:
                </label>
                <div className="flex items-center gap-1 py-1">
                  {[1, 2, 3, 4, 5].map((star) => {
                    const isActive = (hoverClarity || clarityRating) >= star;
                    return (
                      <button
                        key={star}
                        type="button"
                        onClick={() => setClarityRating(star)}
                        onMouseEnter={() => setHoverClarity(star)}
                        onMouseLeave={() => setHoverClarity(0)}
                        className="p-0.5 cursor-pointer transition-transform hover:scale-110 focus:outline-hidden"
                      >
                        <Star
                          size={18}
                          className={isActive ? "fill-sky-400 text-sky-400" : "text-slate-700 fill-transparent"}
                        />
                      </button>
                    );
                  })}
                  <span className="text-[10px] font-mono font-bold text-sky-400 ml-1">
                    {clarityRating > 0 ? `${clarityRating}/5` : "Unrated"}
                  </span>
                </div>
                <p className="text-[9px] text-slate-400">
                  Measures readability, section formatting, and executive scannability.
                </p>
              </div>

              {/* Accuracy Rating */}
              <div className="space-y-1">
                <label className="text-xs font-bold text-slate-200 block">
                  Fact Verification & Accuracy:
                </label>
                <div className="flex items-center gap-1 py-1">
                  {[1, 2, 3, 4, 5].map((star) => {
                    const isActive = (hoverAccuracy || accuracyRating) >= star;
                    return (
                      <button
                        key={star}
                        type="button"
                        onClick={() => setAccuracyRating(star)}
                        onMouseEnter={() => setHoverAccuracy(star)}
                        onMouseLeave={() => setHoverAccuracy(0)}
                        className="p-0.5 cursor-pointer transition-transform hover:scale-110 focus:outline-hidden"
                      >
                        <Star
                          size={18}
                          className={isActive ? "fill-amber-400 text-amber-400" : "text-slate-700 fill-transparent"}
                        />
                      </button>
                    );
                  })}
                  <span className="text-[10px] font-mono font-bold text-amber-400 ml-1">
                    {accuracyRating > 0 ? `${accuracyRating}/5` : "Unrated"}
                  </span>
                </div>
                <p className="text-[9px] text-slate-400">
                  Measures factual veracity, source attribution, and conflict resolution precision.
                </p>
              </div>

            </div>
          </div>

          {/* Section specific comments */}
          <div className="space-y-1.5">
            <div className="flex justify-between items-center">
              <span className="text-[10px] font-extrabold text-slate-400 uppercase tracking-wider block font-mono">
                2. Section-Specific Text Comments (Optional)
              </span>
              <span className="text-[9px] text-slate-500">Provide direct section feedback</span>
            </div>

            <div className="grid grid-cols-2 gap-1.5">
              {REPORT_SECTIONS.map((section) => {
                const isExpanded = expandedSections[section] || false;
                const hasComment = (activeSectionComments[section] || "").trim().length > 0;
                
                return (
                  <div key={section} className="col-span-2 sm:col-span-1">
                    <button
                      type="button"
                      onClick={() => toggleSectionExpand(section)}
                      className={`w-full text-left px-3 py-1.5 rounded-lg border text-xs font-semibold flex items-center justify-between transition-colors cursor-pointer ${
                        hasComment
                          ? "bg-sky-500/10 border-sky-500/20 text-sky-400"
                          : isExpanded
                          ? "bg-slate-950 border-slate-800 text-slate-200"
                          : "bg-slate-900 border-slate-850 text-slate-400 hover:text-slate-200 hover:bg-slate-850"
                      }`}
                    >
                      <span className="truncate">{section}</span>
                      <MessageSquare size={11} className={hasComment ? "text-sky-400" : "text-slate-600"} />
                    </button>
                    
                    {isExpanded && (
                      <div className="mt-1 bg-slate-950 border border-slate-850 rounded-lg p-2 space-y-1">
                        <textarea
                          placeholder={`Add note for ${section}...`}
                          value={activeSectionComments[section] || ""}
                          onChange={(e) => handleSectionCommentChange(section, e.target.value)}
                          className="w-full bg-slate-900 border border-slate-800 rounded-sm p-1.5 text-xs text-slate-200 focus:outline-hidden focus:ring-1 focus:ring-sky-500 min-h-[50px] resize-none"
                        />
                        <div className="flex justify-between items-center text-[9px] text-slate-500">
                          <span>Attached to section</span>
                          <button
                            type="button"
                            onClick={() => toggleSectionExpand(section)}
                            className="text-sky-400 hover:underline cursor-pointer"
                          >
                            Close Note
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* General comments */}
          <div className="space-y-1">
            <span className="text-[10px] font-extrabold text-slate-400 uppercase tracking-wider block font-mono">
              3. General Analyst Feedback & Pipeline Recommendations (Optional)
            </span>
            <textarea
              placeholder="Provide overall feedback regarding report clarity, accuracy, missing telemetry sources, or priority level..."
              value={generalComment}
              onChange={(e) => setGeneralComment(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs text-slate-200 placeholder-slate-600 focus:outline-hidden focus:ring-1 focus:ring-sky-500 min-h-[70px]"
            />
          </div>

          {/* Error / Success messages */}
          {errorMsg && (
            <div className="bg-red-500/10 border border-red-500/20 p-2.5 rounded-lg flex items-center gap-2 text-xs text-red-400">
              <AlertCircle size={14} className="shrink-0" />
              <span>{errorMsg}</span>
            </div>
          )}

          {submitSuccess && (
            <div className="bg-emerald-500/10 border border-emerald-500/20 p-2.5 rounded-lg flex items-center gap-2 text-xs text-emerald-400">
              <Check size={14} className="shrink-0" />
              <span>Feedback stored successfully for Pipeline Run ({pipelineRunId})!</span>
            </div>
          )}

          {/* Action button */}
          <div className="flex justify-end pt-2">
            <button
              type="submit"
              disabled={isSubmitting || clarityRating === 0 || accuracyRating === 0}
              className="bg-sky-500 hover:bg-sky-600 text-slate-950 font-extrabold px-4 py-2 rounded-lg text-xs flex items-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50 disabled:cursor-not-allowed shadow-sm"
            >
              {isSubmitting ? (
                <>
                  <RefreshCw size={13} className="animate-spin" /> Storing Feedback...
                </>
              ) : (
                <>
                  <ThumbsUp size={13} /> Submit Report Feedback
                </>
              )}
            </button>
          </div>
        </form>

        {/* Right Side: Stored Feedbacks & Metrics (2 cols) */}
        <div className="p-5 md:col-span-2 space-y-4 bg-slate-950/20 h-full flex flex-col justify-between">
          <div className="space-y-3">
            <div className="border-b border-slate-800 pb-2">
              <h5 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5">
                <BarChart3 size={13} className="text-sky-400" /> Pipeline Feedback Audit History
              </h5>
              <p className="text-[10px] text-slate-500 mt-1 leading-relaxed">
                Stored feedback associated with specific incident reports and pipeline execution runs.
              </p>
            </div>

            {/* Micro Stats block */}
            <div className="grid grid-cols-2 gap-2">
              <div className="bg-slate-900 border border-slate-850 p-2 rounded-lg">
                <span className="text-[8px] text-slate-500 uppercase block font-bold">Avg Clarity</span>
                <span className="text-sm font-extrabold text-sky-400 block mt-0.5">
                  {feedbacksList.length > 0 ? `${avgClarity} / 5.0` : "N/A"}
                </span>
              </div>
              <div className="bg-slate-900 border border-slate-850 p-2 rounded-lg">
                <span className="text-[8px] text-slate-500 uppercase block font-bold">Avg Accuracy</span>
                <span className="text-sm font-extrabold text-amber-400 block mt-0.5">
                  {feedbacksList.length > 0 ? `${avgAccuracy} / 5.0` : "N/A"}
                </span>
              </div>
            </div>

            {/* Recent Stored feedback feed */}
            <div className="space-y-1.5">
              <span className="text-[9px] font-extrabold text-slate-500 uppercase tracking-wider block font-mono">
                Recent Report Submissions ({feedbacksList.length}):
              </span>
              <div className="max-h-[190px] overflow-y-auto space-y-2 pr-1 text-[11px]">
                {isLoadingFeedbacks ? (
                  <div className="text-center text-slate-600 py-3 text-xs flex items-center justify-center gap-1.5">
                    <RefreshCw size={12} className="animate-spin" /> Loading logs...
                  </div>
                ) : feedbacksList.length === 0 ? (
                  <div className="text-center text-slate-600 py-4 italic text-[10px]">
                    No feedback stored yet. Rate clarity and accuracy above to record feedback!
                  </div>
                ) : (
                  feedbacksList.slice().reverse().map((fb) => (
                    <div key={fb.id} className="bg-slate-900 border border-slate-850 rounded-lg p-2.5 space-y-1.5">
                      <div className="flex justify-between items-start text-[9px] gap-1">
                        <div className="min-w-0">
                          <span className="text-slate-200 font-bold block truncate">{fb.reportTitle}</span>
                          <span className="text-slate-500 font-mono text-[8px] block">Run: {fb.pipelineRunId || "N/A"}</span>
                        </div>
                        <div className="flex flex-col items-end shrink-0 text-[8px] font-mono">
                          <span className="text-sky-400">Clarity: {fb.clarityRating || fb.rating}/5</span>
                          <span className="text-amber-400">Accuracy: {fb.accuracyRating || fb.rating}/5</span>
                        </div>
                      </div>
                      
                      {fb.generalComment && (
                        <p className="text-[10px] text-slate-300 italic bg-slate-950 p-1.5 rounded border border-slate-850">
                          &quot;{fb.generalComment}&quot;
                        </p>
                      )}

                      {fb.sectionComments && fb.sectionComments.length > 0 && (
                        <div className="flex flex-wrap gap-1 pt-0.5">
                          {fb.sectionComments.map((sc, scIdx) => (
                            <span
                              key={scIdx}
                              className="text-[8px] bg-slate-950 text-sky-400 px-1.5 py-0.5 rounded border border-slate-850 max-w-[130px] truncate"
                              title={`${sc.sectionName}: ${sc.comment}`}
                            >
                              📝 {sc.sectionName}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-850 p-2.5 rounded-lg text-center text-[9px] text-slate-400 font-medium">
            Stored feedback is associated with specific pipeline runs and report titles.
          </div>
        </div>
      </div>
    </div>
  );
}
