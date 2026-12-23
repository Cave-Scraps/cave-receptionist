package com.cavescraps.bastion.audit.application;

import com.cavescraps.bastion.audit.api.AuditFacade;
import com.cavescraps.bastion.audit.api.dto.AuditEventDto;
import com.cavescraps.bastion.audit.api.dto.AuditQueryFilterDto;
import com.cavescraps.bastion.audit.domain.exception.AuditPersistenceException;
import com.cavescraps.bastion.audit.domain.model.AuditRecord;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import org.springframework.stereotype.Service;

@Service
public class AuditServiceImpl implements AuditFacade {

    private final AuditLogStore auditLogStore;
    private final Clock clock;

    public AuditServiceImpl(AuditLogStore auditLogStore, Clock clock) {
        this.auditLogStore = Objects.requireNonNull(auditLogStore, "auditLogStore must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @Override
    public AuditEventDto recordEvent(AuditEventDto event) {
        Objects.requireNonNull(event, "event must not be null");

        UUID eventId = (event.eventId() == null) ? UUID.randomUUID() : event.eventId();
        Instant occurredAt = (event.occurredAt() == null) ? Instant.now(clock) : event.occurredAt();

        AuditRecord record = new AuditRecord(
                eventId,
                event.tenantId(),
                event.appId(),
                event.userId(),
                event.clientIp(),
                event.userAgent(),
                event.correlationId(),
                event.actionType(),
                event.outcome(),
                event.detail(),
                occurredAt
        );

        try {
            AuditRecord saved = auditLogStore.save(record);
            if (saved == null) {
                throw new AuditPersistenceException("AuditLogStore returned null after saving event " + eventId);
            }
            return toDto(saved);
        } catch (AuditPersistenceException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new AuditPersistenceException("Failed to persist audit event " + eventId, ex);
        }
    }

    @Override
    public List<AuditEventDto> findEvents(AuditQueryFilterDto filter) {
        Objects.requireNonNull(filter, "filter must not be null");

        try {
            List<AuditRecord> records = auditLogStore.query(filter);
            if (records == null) {
                throw new AuditPersistenceException("AuditLogStore returned null for tenant " + filter.tenantId());
            }
            return records.stream()
                    .filter(Objects::nonNull)
                    .map(AuditServiceImpl::toDto)
                    .toList();
        } catch (AuditPersistenceException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new AuditPersistenceException("Failed to query audit events for tenant " + filter.tenantId(), ex);
        }
    }

    public static AuditEventDto toDto(AuditRecord record) {
        Objects.requireNonNull(record, "record must not be null");
        return new AuditEventDto(
                record.eventId(),
                record.tenantId(),
                record.appId(),
                record.userId(),
                record.clientIp(),
                record.userAgent(),
                record.correlationId(),
                record.actionType(),
                record.outcome(),
                record.detail(),
                record.occurredAt()
        );
    }
}