package com.cavescraps.bastion.web.controller;

import com.cavescraps.bastion.audit.api.AuditFacade;
import com.cavescraps.bastion.audit.api.dto.AuditEventDto;
import com.cavescraps.bastion.audit.api.dto.AuditQueryFilterDto;
import com.cavescraps.bastion.audit.domain.model.AuditActionType;
import com.cavescraps.bastion.audit.domain.model.AuditOutcome;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@Validated
@RestController
@RequestMapping("/api/audit")
public class AuditController {

    private final AuditFacade auditFacade;

    public AuditController(AuditFacade auditFacade) {
        this.auditFacade = Objects.requireNonNull(auditFacade, "auditFacade must not be null");
    }

    @GetMapping("/events")
    public ResponseEntity<List<AuditEventDto>> getEvents(
            @RequestParam @NotBlank String tenantId,
            @RequestParam(required = false) String appId,
            @RequestParam(required = false) String userId,
            @RequestParam(required = false) AuditActionType actionType,
            @RequestParam(required = false) AuditOutcome outcome,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(defaultValue = "100") @Min(1) @Max(500) int limit
    ) {
        AuditQueryFilterDto filter = new AuditQueryFilterDto(
                tenantId.trim(),
                blankToNull(appId),
                blankToNull(userId),
                actionType,
                outcome,
                from,
                to,
                limit
        );
        return ResponseEntity.ok(auditFacade.findEvents(filter));
    }

    private String blankToNull(String value) {
        return (value == null || value.isBlank()) ? null : value.trim();
    }
}