package com.cavescraps.bastion.audit.application;

import com.cavescraps.bastion.audit.api.dto.AuditQueryFilterDto;
import com.cavescraps.bastion.audit.domain.exception.AuditPersistenceException;
import com.cavescraps.bastion.audit.domain.model.AuditRecord;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Repository;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

@Repository
public class RedisAuditLogStore implements AuditLogStore {

    private static final long MAX_EVENTS_PER_TENANT = 2000L;

    private final StringRedisTemplate redisTemplate;
    private final JsonMapper jsonMapper;

    public RedisAuditLogStore(StringRedisTemplate redisTemplate, JsonMapper jsonMapper) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
        this.jsonMapper = Objects.requireNonNull(jsonMapper, "jsonMapper must not be null");
    }

    @Override
    public AuditRecord save(AuditRecord record) {
        Objects.requireNonNull(record, "record must not be null");
        String key = keyForTenant(record.tenantId());
        try {
            String json = jsonMapper.writeValueAsString(record);
            redisTemplate.opsForList().leftPush(key, json);
            redisTemplate.opsForList().trim(key, 0L, MAX_EVENTS_PER_TENANT - 1L);
            return record;
        } catch (JacksonException ex) {
            throw new AuditPersistenceException("Failed to serialize audit record " + record.eventId(), ex);
        } catch (RuntimeException ex) {
            throw new AuditPersistenceException("Failed to write audit record " + record.eventId() + " to Redis", ex);
        }
    }

    @Override
    public List<AuditRecord> query(AuditQueryFilterDto filter) {
        Objects.requireNonNull(filter, "filter must not be null");
        String key = keyForTenant(filter.tenantId());
        try {
            List<String> rawEvents = redisTemplate.opsForList().range(key, 0L, -1L);
            if (rawEvents == null || rawEvents.isEmpty()) {
                return List.of();
            }
            return rawEvents.stream()
                    .map(this::deserialize)
                    .filter(r -> matchesFilter(r, filter))
                    .sorted(Comparator.comparing(AuditRecord::occurredAt).reversed())
                    .limit(filter.limit())
                    .toList();
        } catch (AuditPersistenceException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new AuditPersistenceException("Failed to query audit records from Redis for tenant " + filter.tenantId(), ex);
        }
    }

    private AuditRecord deserialize(String json) {
        try {
            return jsonMapper.readValue(json, AuditRecord.class);
        } catch (JacksonException ex) {
            throw new AuditPersistenceException("Failed to deserialize stored audit record", ex);
        }
    }

    private boolean matchesFilter(AuditRecord record, AuditQueryFilterDto filter) {
        if (!record.tenantId().equals(filter.tenantId())) {
            return false;
        }
        if (filter.appId() != null && !filter.appId().equals(record.appId())) {
            return false;
        }
        if (filter.userId() != null && !filter.userId().equals(record.userId())) {
            return false;
        }
        if (filter.actionType() != null && filter.actionType() != record.actionType()) {
            return false;
        }
        if (filter.outcome() != null && filter.outcome() != record.outcome()) {
            return false;
        }
        if (filter.from() != null && record.occurredAt().isBefore(filter.from())) {
            return false;
        }
        if (filter.to() != null && record.occurredAt().isAfter(filter.to())) {
            return false;
        }
        return true;
    }

    private static String keyForTenant(String tenantId) {
        return "bastion:audit:" + tenantId;
    }
}