package org.henbru.antidos.collector.web;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.List;
import java.util.Optional;

import jakarta.servlet.http.HttpServletResponse;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.model.DailyReport;
import org.henbru.antidos.collector.model.DailyReportNote;
import org.henbru.antidos.collector.report.DailyReportService;
import org.henbru.antidos.collector.security.CollectorAuthContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * Controller serving the Daily Operational Reports dashboard (/reports)
 * and endpoints for viewing, downloading, operator notes, and on-demand generation.
 */
@Controller
@ConditionalOnWebApplication
@SuppressWarnings("null")
public class DailyReportController {

	private static final Logger log = LoggerFactory.getLogger(DailyReportController.class);

	private final DailyReportService dailyReportService;
	private final CollectorProperties properties;

	public DailyReportController(DailyReportService dailyReportService, CollectorProperties properties) {
		this.dailyReportService = dailyReportService;
		this.properties = properties;
	}

	@ModelAttribute("demoMode")
	public boolean demoMode() {
		return properties.isDemoMode();
	}

	@GetMapping("/reports")
	public String reportsPage(
			@RequestParam(required = false) String date,
			Model model
	) {
		List<DailyReport> reports = dailyReportService.getRecentReports(90);
		model.addAttribute("reports", reports);

		String targetDate = date;
		if (targetDate == null || targetDate.isBlank()) {
			targetDate = !reports.isEmpty() ? reports.getFirst().reportDate() : LocalDate.now().toString();
		}

		populateReportModel(model, targetDate);
		return "reports";
	}

	@GetMapping("/reports/{date}")
	public String reportByDate(@PathVariable String date) {
		String safeDate = validateIsoDateOrNull(date);
		return safeDate != null ? ("redirect:/reports?date=" + safeDate) : "redirect:/reports";
	}

	@GetMapping("/reports/{date}/content")
	public String reportContentFragment(@PathVariable String date, Model model) {
		populateReportModel(model, date);
		return "fragments/report-content :: reportContent";
	}

	@GetMapping("/reports/{date}/note/modal")
	public String reportNoteModal(@PathVariable String date, Model model) {
		String cleanDate = date.trim();
		Optional<DailyReportNote> note = dailyReportService.getNote(cleanDate);
		model.addAttribute("reportDate", cleanDate);
		model.addAttribute("note", note.orElse(null));
		return "fragments/report-note-modal :: reportNoteModal";
	}

	@PostMapping("/reports/{date}/note")
	public String saveReportNote(
			@PathVariable String date,
			@RequestParam(required = false, defaultValue = "") String noteMarkdown,
			@RequestHeader(value = "HX-Request", required = false) String hxRequest,
			HttpServletResponse response,
			Model model,
			RedirectAttributes redirectAttributes
	) {
		String cleanDate = date.trim();
		if (properties.isViewerMode() || CollectorAuthContext.isAiAgent()) {
			String msg = CollectorAuthContext.isAiAgent()
					? "AI_AGENT callers must use guarded /api/v1/reports endpoints instead of Web-UI routes."
					: "Operator notes cannot be saved in read-only VIEWER mode.";
			return rejectViewerMutation(cleanDate, hxRequest, response, model, msg);
		}
		dailyReportService.saveNote(cleanDate, noteMarkdown);
		if (!"true".equalsIgnoreCase(hxRequest)) {
			redirectAttributes.addFlashAttribute("successMessage", "Operator note saved successfully.");
			String safeDate = validateIsoDateOrNull(cleanDate);
			return safeDate != null ? ("redirect:/reports?date=" + safeDate) : "redirect:/reports";
		}
		populateReportModel(model, cleanDate);
		model.addAttribute("noteActionMessage", "Operator note saved successfully.");
		return "fragments/report-content :: reportContent";
	}

	@DeleteMapping("/reports/{date}/note")
	public String deleteReportNote(
			@PathVariable String date,
			@RequestHeader(value = "HX-Request", required = false) String hxRequest,
			HttpServletResponse response,
			Model model,
			RedirectAttributes redirectAttributes
	) {
		String cleanDate = date.trim();
		if (properties.isViewerMode() || CollectorAuthContext.isAiAgent()) {
			String msg = CollectorAuthContext.isAiAgent()
					? "AI_AGENT callers must use guarded /api/v1/reports endpoints instead of Web-UI routes."
					: "Operator notes cannot be removed in read-only VIEWER mode.";
			return rejectViewerMutation(cleanDate, hxRequest, response, model, msg);
		}
		dailyReportService.deleteNote(cleanDate);
		if (!"true".equalsIgnoreCase(hxRequest)) {
			redirectAttributes.addFlashAttribute("successMessage", "Operator note removed.");
			String safeDate = validateIsoDateOrNull(cleanDate);
			return safeDate != null ? ("redirect:/reports?date=" + safeDate) : "redirect:/reports";
		}
		populateReportModel(model, cleanDate);
		model.addAttribute("noteActionMessage", "Operator note removed.");
		return "fragments/report-content :: reportContent";
	}

	private static String validateIsoDateOrNull(String date) {
		if (date == null || date.isBlank()) {
			return null;
		}
		try {
			return LocalDate.parse(date.trim()).toString();
		} catch (Exception e) {
			return null;
		}
	}

	private void populateReportModel(Model model, String date) {
		String targetDate = (date != null && !date.isBlank()) ? date.trim() : LocalDate.now().toString();
		Optional<DailyReport> found = dailyReportService.getReport(targetDate);
		DailyReport selected = found.orElse(null);

		Optional<DailyReportNote> foundNote = dailyReportService.getNote(targetDate);
		DailyReportNote currentNote = foundNote.orElse(null);

		String renderedHtml = selected != null ? dailyReportService.renderToHtml(selected.reportMarkdown()) : "";
		String renderedNoteHtml = (currentNote != null && currentNote.hasContent()) ? dailyReportService.renderToHtml(currentNote.noteMarkdown()) : "";

		LocalDate parsedDate = null;
		try {
			parsedDate = LocalDate.parse(targetDate);
		} catch (Exception _) {
		}

		boolean rawTelemetryAvailable = parsedDate != null && dailyReportService.hasRawTelemetry(parsedDate);

		model.addAttribute("selectedReport", selected);
		model.addAttribute("selectedDate", targetDate);
		model.addAttribute("renderedHtml", renderedHtml);
		model.addAttribute("currentNote", currentNote);
		model.addAttribute("renderedNoteHtml", renderedNoteHtml);
		model.addAttribute("todayDate", LocalDate.now().toString());
		model.addAttribute("yesterdayDate", LocalDate.now().minusDays(1).toString());
		model.addAttribute("datesWithNotes", dailyReportService.getDatesWithNotes());
		model.addAttribute("rawTelemetryAvailable", rawTelemetryAvailable);
	}

	@GetMapping("/reports/{date}/download")
	public ResponseEntity<byte[]> downloadMarkdown(@PathVariable String date) {
		Optional<DailyReport> found = dailyReportService.getReport(date.trim());
		if (found.isEmpty()) {
			return ResponseEntity.notFound().build();
		}

		DailyReport report = found.get();
		byte[] markdownBytes = report.reportMarkdown().getBytes(StandardCharsets.UTF_8);
		String filename = "antidos-report-" + report.reportDate() + ".md";

		return ResponseEntity.ok()
				.header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
				.contentType(new MediaType("text", "markdown", StandardCharsets.UTF_8))
				.contentLength(markdownBytes.length)
				.body(markdownBytes);
	}

	@PostMapping("/reports/generate")
	public String generateReport(
			@RequestParam(required = false) String date,
			HttpServletResponse response,
			Model model,
			RedirectAttributes redirectAttributes
	) {
		if (properties.isViewerMode() || CollectorAuthContext.isAiAgent()) {
			String fallbackDate = (date != null && !date.isBlank()) ? date.trim() : LocalDate.now().minusDays(1).toString();
			String msg = CollectorAuthContext.isAiAgent()
					? "AI_AGENT callers must use guarded /api/v1/reports endpoints instead of Web-UI routes."
					: "Report generation is disabled in read-only VIEWER mode.";
			return rejectViewerMutation(fallbackDate, null, response, model, msg);
		}
		LocalDate targetDate;
		try {
			if (date != null && !date.isBlank()) {
				targetDate = LocalDate.parse(date.trim());
			} else {
				targetDate = LocalDate.now().minusDays(1);
			}
		} catch (Exception e) {
			redirectAttributes.addFlashAttribute("errorMessage", "Invalid date format: " + date + " (expected YYYY-MM-DD)");
			return "redirect:/reports";
		}

		// Prevent accidental erasure when raw slot telemetry is missing
		if (!dailyReportService.hasRawTelemetry(targetDate)) {
			Optional<DailyReport> existing = dailyReportService.getReport(targetDate.toString());
			if (existing.isPresent() && (existing.get().totalRequests() > 0 || existing.get().serverCount() > 0)) {
				redirectAttributes.addFlashAttribute("errorMessage",
						"Cannot re-aggregate report for " + targetDate + ": Raw slot telemetry has been pruned by retention policy. The existing archived report was preserved.");
				return "redirect:/reports?date=" + targetDate;
			}
		}

		try {
			DailyReport generated = dailyReportService.generateDailyReport(targetDate);
			redirectAttributes.addFlashAttribute("successMessage",
					"Report for " + targetDate + " generated successfully (" + generated.totalRequests() + " requests processed).");
			return "redirect:/reports?date=" + targetDate;
		} catch (IllegalStateException e) {
			log.warn("Blocked unsafe daily report generation for {}: {}", targetDate, e.getMessage());
			redirectAttributes.addFlashAttribute("errorMessage", e.getMessage());
			return "redirect:/reports?date=" + targetDate;
		} catch (Exception e) {
			log.error("Failed to generate daily report for {}: {}", targetDate, e.getMessage(), e);
			redirectAttributes.addFlashAttribute("errorMessage", "Error generating report for " + targetDate + ": " + e.getMessage());
			return "redirect:/reports?date=" + targetDate;
		}
	}

	private String rejectViewerMutation(
			String targetDate,
			String hxRequest,
			HttpServletResponse response,
			Model model,
			String message
	) {
		response.setStatus(HttpStatus.FORBIDDEN.value());
		populateReportModel(model, targetDate);
		model.addAttribute("errorMessage", message);
		if ("true".equalsIgnoreCase(hxRequest)) {
			model.addAttribute("noteActionError", message);
			return "fragments/report-content :: reportContent";
		}
		model.addAttribute("reports", dailyReportService.getRecentReports(90));
		return "reports";
	}
}
