package com.cavescraps.bastion.audit.application;

import com.cavescraps.bastion.audit.api.dto.AuditQueryFilterDto;
import com.cavescraps.bastion.audit.domain.model.AuditRecord;
import java.util.List;

public interface AuditLogStore {

    /**
     * Persists an immutable audit record and returns the stored record.
     */
    AuditRecord save(AuditRecord record);

    /**
     * Queries persisted audit records matching the supplied filter.
     */
    List<AuditRecord> query(AuditQueryFilterDto filter);
}