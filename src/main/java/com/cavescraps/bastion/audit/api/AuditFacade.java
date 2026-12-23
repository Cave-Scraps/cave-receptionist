package com.cavescraps.bastion.audit.api;

import com.cavescraps.bastion.audit.api.dto.AuditEventDto;
import com.cavescraps.bastion.audit.api.dto.AuditQueryFilterDto;
import java.util.List;

public interface AuditFacade {

    /**
     * Records a structured audit event and returns the persisted event snapshot.
     */
    AuditEventDto recordEvent(AuditEventDto event);

    /**
     * Queries audit events matching the supplied tenant-scoped filter criteria.
     */
    List<AuditEventDto> findEvents(AuditQueryFilterDto filter);
}