/// The tables that a query can read, for a model. A test compares it with the query engine.
pub const TABLES: &str = "\
events_current: event_id, event_time, source_id, parser_id, raw_object_id, position, ocsf, unmapped, entities, \
indexed_values, received_at
signals: signal_id, rule_id, rule_version, severity, source_id, event_time, window_start, window_end, mandatory_alert, \
is_replay, entities, event_ids
signal_entities: signal_id, entity_type, entity_value, event_time, source_id, rule_id, severity
group_reviews: entity_type, entity_value, window_start, reviewed_at, math_score, model_result, reason
case_history: case_id, changed_at, change, actor, signal_ids, merged_into_case_id
parse_failures: raw_object_id, record_index, source_id, parser_id, error, state
stage_stats: stage, source_id, window_start, window_end, records_in, records_out, failures, skipped, bytes";
