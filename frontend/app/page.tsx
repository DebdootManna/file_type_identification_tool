"use client";

import { useState, useCallback } from "react";
import { Upload, FileText, ShieldAlert, Activity, Search, ShieldCheck, Info, ChevronRight, BarChart3, AlertTriangle } from "lucide-react";
import { motion, AnimatePresence } from "framer-motion";
import axios from "axios";
import { cn } from "@/lib/utils";

const API_BASE_URL = "http://localhost:8000";

interface AnalysisResult {
  file_path: string;
  success: boolean;
  file_info: {
    filename: string;
    size: number;
    extension: string;
    mime_type?: string;
  };
  summary: {
    identified_type: string;
    mime_type: string;
    confidence: number;
    category: string;
    overall_threat_level: number;
    risk_score: number;
    indicators: {
      indicator: string;
      confidence: number;
      details: any;
    }[];
    consensus: {
      strength: string;
      agreeing_analyzers: number;
      total_analyzers: number;
      alternative_types: string[];
    };
    warnings: string[];
    errors: string[];
  };
  metadata: {
    hashes: Record<string, string>;
    is_text: boolean;
    encoding: string;
  };
  analyzer_results: Record<string, any>;
  analysis_time: number;
}

export default function Home() {
  const [file, setFile] = useState<File | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const handleDrag = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFileSelect(e.dataTransfer.files[0]);
    }
  }, []);

  const handleFileSelect = (selectedFile: File) => {
    setFile(selectedFile);
    setError(null);
    analyzeFile(selectedFile);
  };

  const analyzeFile = async (fileToAnalyze: File) => {
    setIsUploading(true);
    setResult(null);
    setError(null);

    const formData = new FormData();
    formData.append("file", fileToAnalyze);

    try {
      const response = await axios.post(`${API_BASE_URL}/api/analyze`, formData, {
        headers: {
          "Content-Type": "multipart/form-data",
        },
      });
      setResult(response.data);
    } catch (err: any) {
      setError(err.response?.data?.detail || "Failed to analyze file. Is the backend running?");
      console.error(err);
    } finally {
      setIsUploading(false);
    }
  };

  return (
    <main className="min-h-screen bg-[#0a0a0c] text-slate-200 font-sans selection:bg-blue-500/30">
      {/* Background decoration */}
      <div className="fixed inset-0 overflow-hidden pointer-events-none">
        <div className="absolute top-[-10%] left-[-10%] w-[40%] h-[40%] bg-blue-900/10 blur-[120px] rounded-full" />
        <div className="absolute bottom-[-10%] right-[-10%] w-[40%] h-[40%] bg-purple-900/10 blur-[120px] rounded-full" />
      </div>

      <div className="relative max-w-6xl mx-auto px-6 py-12">
        {/* Header */}
        <header className="mb-12 text-center">
          <motion.div 
            initial={{ opacity: 0, y: -20 }}
            animate={{ opacity: 1, y: 0 }}
            className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-500/10 border border-blue-500/20 text-blue-400 text-xs font-medium mb-4"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            V1.0.0 Stable
          </motion.div>
          <motion.h1 
            initial={{ opacity: 0, y: -20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.1 }}
            className="text-5xl font-bold tracking-tight bg-gradient-to-b from-white to-slate-400 bg-clip-text text-transparent mb-4"
          >
            File Analyzer
          </motion.h1>
          <motion.p 
            initial={{ opacity: 0, y: -20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.2 }}
            className="text-slate-400 max-w-xl mx-auto text-lg"
          >
            Advanced forensic file identification with ML-powered classification and YARA scanning.
          </motion.p>
        </header>

        {/* Upload Zone */}
        <section className="mb-12">
          <motion.div
            initial={{ opacity: 0, scale: 0.95 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ delay: 0.3 }}
            onDragEnter={handleDrag}
            onDragLeave={handleDrag}
            onDragOver={handleDrag}
            onDrop={handleDrop}
            className={cn(
              "relative group border-2 border-dashed rounded-3xl p-12 transition-all duration-300 ease-out flex flex-col items-center justify-center text-center overflow-hidden",
              dragActive 
                ? "border-blue-500 bg-blue-500/5 shadow-[0_0_40px_-10px_rgba(59,130,246,0.3)]" 
                : "border-slate-800 bg-slate-900/20 hover:border-slate-700 hover:bg-slate-900/30",
              isUploading && "pointer-events-none opacity-60"
            )}
          >
            <div className="relative z-10">
              <div className={cn(
                "w-20 h-20 rounded-2xl flex items-center justify-center mx-auto mb-6 transition-transform duration-500 group-hover:scale-110",
                dragActive ? "bg-blue-500 text-white" : "bg-slate-800 text-slate-400 group-hover:bg-slate-700 group-hover:text-blue-400"
              )}>
                {isUploading ? (
                  <Activity className="w-10 h-10 animate-pulse" />
                ) : (
                  <Upload className="w-10 h-10" />
                )}
              </div>
              <h3 className="text-xl font-semibold mb-2">
                {isUploading ? "Analyzing..." : dragActive ? "Drop to Scan" : "Drag & Drop File"}
              </h3>
              <p className="text-slate-500 text-sm max-w-xs mx-auto mb-6">
                Supports executables, documents, archives, images and more. Up to 100MB.
              </p>
              
              <label className="relative inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-white text-black font-semibold cursor-pointer hover:bg-slate-200 transition-colors shadow-lg active:scale-95">
                <Search className="w-4 h-4" />
                Browse Files
                <input 
                  type="file" 
                  className="hidden" 
                  onChange={(e) => e.target.files?.[0] && handleFileSelect(e.target.files[0])}
                />
              </label>
            </div>

            {/* Scanning animation overlay */}
            <AnimatePresence>
              {isUploading && (
                <motion.div 
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  className="absolute inset-0 z-0 bg-blue-500/5"
                >
                  <motion.div 
                    animate={{ top: ["0%", "100%", "0%"] }}
                    transition={{ duration: 2, repeat: Infinity, ease: "linear" }}
                    className="absolute inset-x-0 h-1 bg-gradient-to-r from-transparent via-blue-500 to-transparent blur-sm"
                  />
                </motion.div>
              )}
            </AnimatePresence>
          </motion.div>

          {error && (
            <motion.div 
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              className="mt-4 p-4 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 flex items-start gap-3"
            >
              <AlertTriangle className="w-5 h-5 shrink-0" />
              <p className="text-sm">{error}</p>
            </motion.div>
          )}
        </section>

        {/* Results */}
        <AnimatePresence mode="wait">
          {result && (
            <motion.div
              key={result.file_path}
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -20 }}
              className="space-y-8"
            >
              <div className="space-y-8">
                {/* Top Summary Section */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                  {/* Main Info Card */}
                  <div className="md:col-span-2 p-8 rounded-3xl bg-slate-900/40 border border-slate-800 flex flex-col justify-between">
                    <div>
                      <div className="flex items-center gap-3 mb-6">
                        <div className="p-3 rounded-xl bg-blue-500/10 text-blue-400">
                          <FileText className="w-6 h-6" />
                        </div>
                        <div>
                          <h2 className="text-2xl font-bold truncate max-w-md">{result.file_info.filename}</h2>
                          <p className="text-slate-500 text-sm">{(result.file_info.size / 1024).toFixed(2)} KB • {result.file_info.extension.toUpperCase()}</p>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-8 mb-8">
                        <div>
                          <p className="text-slate-500 text-xs uppercase tracking-wider font-bold mb-1">Identified Type</p>
                          <p className="text-xl font-semibold text-white">{result.summary.identified_type}</p>
                        </div>
                        <div>
                          <p className="text-slate-500 text-xs uppercase tracking-wider font-bold mb-1">Confidence</p>
                          <div className="flex items-end gap-2">
                            <p className="text-xl font-semibold text-white">{(result.summary.confidence * 100).toFixed(1)}%</p>
                            <div className="h-6 w-24 bg-slate-800 rounded-full overflow-hidden mb-1">
                              <motion.div 
                                initial={{ width: 0 }}
                                animate={{ width: `${result.summary.confidence * 100}%` }}
                                className={cn(
                                  "h-full",
                                  result.summary.confidence > 0.8 ? "bg-green-500" : result.summary.confidence > 0.4 ? "bg-yellow-500" : "bg-red-500"
                                )}
                              />
                            </div>
                          </div>
                        </div>
                        <div>
                          <p className="text-slate-500 text-xs uppercase tracking-wider font-bold mb-1">Category</p>
                          <p className="text-xl font-semibold text-white capitalize">{result.summary.category}</p>
                        </div>
                        <div>
                          <p className="text-slate-500 text-xs uppercase tracking-wider font-bold mb-1">MIME Type</p>
                          <p className="text-xl font-semibold text-white">{result.summary.mime_type}</p>
                        </div>
                      </div>
                    </div>

                    <div className="pt-6 border-t border-slate-800 flex items-center justify-between">
                      <div className="flex items-center gap-4">
                        <div className="flex flex-col">
                          <span className="text-slate-500 text-[10px] uppercase font-bold">Consensus</span>
                          <span className={cn(
                            "text-xs font-bold px-2 py-0.5 rounded-md",
                            result.summary.consensus.strength === 'strong' ? "bg-green-500/10 text-green-400" : 
                            result.summary.consensus.strength === 'moderate' ? "bg-yellow-500/10 text-yellow-400" : "bg-red-500/10 text-red-400"
                          )}>
                            {result.summary.consensus.strength.toUpperCase()}
                          </span>
                        </div>
                      </div>
                      <div className="text-right">
                        <span className="text-slate-500 text-[10px] uppercase font-bold block">Analysis Time</span>
                        <span className="text-sm font-mono text-slate-300">{result.analysis_time.toFixed(3)}s</span>
                      </div>
                    </div>
                  </div>

                  {/* Security Assessment Card */}
                  <div className="p-8 rounded-3xl bg-slate-900/40 border border-slate-800">
                    <h3 className="text-sm font-bold text-slate-500 uppercase tracking-widest mb-6 flex items-center gap-2">
                      <ShieldAlert className="w-4 h-4" />
                      Security Assessment
                    </h3>
                    
                    <div className="space-y-6">
                      {/* Risk Meter */}
                      <div>
                        <div className="flex items-center justify-between mb-2">
                          <span className="text-[10px] font-bold text-slate-500 uppercase">Risk Score</span>
                          <span className={cn(
                            "text-xs font-bold",
                            result.summary.risk_score > 3 ? "text-red-500" : result.summary.risk_score > 1.5 ? "text-yellow-500" : "text-green-500"
                          )}>
                            {(result.summary.risk_score * 2.5).toFixed(1)} / 10
                          </span>
                        </div>
                        <div className="h-2 w-full bg-slate-800 rounded-full overflow-hidden">
                          <motion.div 
                            initial={{ width: 0 }}
                            animate={{ width: `${(result.summary.risk_score / 4) * 100}%` }}
                            className={cn(
                              "h-full",
                              result.summary.risk_score > 3 ? "bg-red-500" : result.summary.risk_score > 1.5 ? "bg-yellow-500" : "bg-green-500"
                            )}
                          />
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-4">
                        <div className="p-3 rounded-xl bg-slate-950/40 border border-slate-800">
                          <p className="text-[9px] font-bold text-slate-600 uppercase mb-1">Threat Level</p>
                          <p className={cn(
                            "text-xs font-bold uppercase",
                            result.summary.overall_threat_level >= 3 ? "text-red-500" : result.summary.overall_threat_level >= 1 ? "text-yellow-500" : "text-green-500"
                          )}>
                            {result.summary.overall_threat_level === 4 ? "Critical" : 
                             result.summary.overall_threat_level === 3 ? "High" :
                             result.summary.overall_threat_level === 2 ? "Medium" :
                             result.summary.overall_threat_level === 1 ? "Low" : "None"}
                          </p>
                        </div>
                        <div className="p-3 rounded-xl bg-slate-950/40 border border-slate-800">
                          <p className="text-[9px] font-bold text-slate-600 uppercase mb-1">Status</p>
                          <p className="text-xs font-bold">
                            {result.summary.overall_threat_level >= 2 ? "⚠️ Malicious" : "✅ Clean"}
                          </p>
                        </div>
                      </div>

                      <div className="space-y-3 pt-2">
                        <p className="text-[10px] font-bold text-slate-500 uppercase">Detection Indicators</p>
                        {result.summary.indicators.length > 0 ? (
                          result.summary.indicators.slice(0, 5).map((indicatorObj, idx) => (
                            <div key={idx} className="flex items-start gap-3 p-3 rounded-xl bg-red-500/5 border border-red-500/10">
                              <AlertTriangle className="w-4 h-4 text-red-500 shrink-0 mt-0.5" />
                              <div className="flex flex-col">
                                <span className="text-xs text-red-200/80 leading-relaxed font-medium">
                                  {indicatorObj.indicator.replace(/_/g, ' ')}
                                </span>
                                {indicatorObj.confidence > 0 && (
                                  <span className="text-[10px] text-red-500/60 font-mono">
                                    Confidence: {(indicatorObj.confidence * 100).toFixed(0)}%
                                  </span>
                                )}
                              </div>
                            </div>
                          ))
                        ) : (
                          <div className="flex flex-col items-center justify-center py-8 text-center">
                            <ShieldCheck className="w-12 h-12 text-green-500/20 mb-3" />
                            <p className="text-sm text-slate-500">No immediate threats detected</p>
                          </div>
                        )}
                        
                        {result.summary.warnings.length > 0 && (
                          <div className="pt-4 mt-4 border-t border-slate-800">
                            <p className="text-[10px] font-bold text-yellow-500/60 uppercase mb-2">Warnings</p>
                            <div className="space-y-2">
                              {result.summary.warnings.map((w, i) => (
                                <p key={i} className="text-[11px] text-yellow-200/60">• {w}</p>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Detailed Results Section */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  {/* Analyzer breakdown */}
                  <div className="p-8 rounded-3xl bg-slate-900/40 border border-slate-800">
                    <h3 className="text-sm font-bold text-slate-500 uppercase tracking-widest mb-6 flex items-center gap-2">
                      <BarChart3 className="w-4 h-4" />
                      Analyzer Consensus
                    </h3>
                    <div className="space-y-4">
                      {Object.entries(result.analyzer_results).map(([name, data]: [string, any]) => (
                        <div key={name} className="group flex items-center justify-between p-4 rounded-2xl bg-slate-950/40 border border-slate-800 hover:border-slate-700 transition-colors">
                          <div className="flex items-center gap-3">
                            <div className="w-8 h-8 rounded-lg bg-slate-800 flex items-center justify-center text-[10px] font-bold group-hover:bg-blue-500/20 group-hover:text-blue-400 transition-colors">
                              {name.slice(0, 2).toUpperCase()}
                            </div>
                            <div>
                              <p className="text-sm font-medium capitalize">{name.replace(/_/g, ' ')}</p>
                              <p className="text-[10px] text-slate-500">{data.file_type || "No detection"}</p>
                            </div>
                          </div>
                          <div className="text-right">
                            <p className="text-xs font-mono">{(data.confidence * 100).toFixed(0)}%</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Metadata & Hashes */}
                  <div className="p-8 rounded-3xl bg-slate-900/40 border border-slate-800">
                    <h3 className="text-sm font-bold text-slate-500 uppercase tracking-widest mb-6 flex items-center gap-2">
                      <Info className="w-4 h-4" />
                      File Artifacts
                    </h3>
                    <div className="space-y-6">
                      <div>
                        <p className="text-[10px] font-bold text-slate-500 uppercase mb-3">Cryptographic Hashes</p>
                        <div className="space-y-2">
                          {Object.entries(result.metadata.hashes).map(([algo, hash]) => (
                            <div key={algo} className="p-3 rounded-xl bg-slate-950/40 border border-slate-800">
                              <p className="text-[9px] font-bold text-slate-600 uppercase mb-1">{algo}</p>
                              <p className="text-[10px] font-mono text-slate-400 break-all">{hash}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                      
                      <div className="grid grid-cols-2 gap-4">
                        <div className="p-3 rounded-xl bg-slate-950/40 border border-slate-800">
                          <p className="text-[9px] font-bold text-slate-600 uppercase mb-1">Text-based</p>
                          <p className="text-xs">{result.metadata.is_text ? "Yes" : "No"}</p>
                        </div>
                        <div className="p-3 rounded-xl bg-slate-950/40 border border-slate-800">
                          <p className="text-[9px] font-bold text-slate-600 uppercase mb-1">Encoding</p>
                          <p className="text-xs">{result.metadata.encoding}</p>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Footer */}
        {!result && !isUploading && (
           <footer className="mt-20 text-center opacity-40">
              <p className="text-xs text-slate-500">Powered by Gemini CLI & VirusTotal-inspired Engine</p>
           </footer>
        )}
      </div>
    </main>
  );
}
