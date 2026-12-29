#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RaEngineHandle RaEngineHandle;

char* ra_bpf_init(void);
RaEngineHandle* ra_engine_new(int sim_mode, const char* storage_db_path);
void ra_engine_start(RaEngineHandle* handle);
void ra_engine_destroy(RaEngineHandle* handle);
void ra_free_string(char* ptr);

char* ra_get_status_json(RaEngineHandle* handle);
char* ra_get_timeline_json(RaEngineHandle* handle, uint64_t range_secs);
char* ra_get_apps_json(RaEngineHandle* handle);
char* ra_get_hosts_json(RaEngineHandle* handle);
char* ra_get_traffic_json(RaEngineHandle* handle);
char* ra_get_alerts_json(RaEngineHandle* handle, uint16_t filter_event_id);
char* ra_get_things_json(RaEngineHandle* handle);

void ra_set_firewall_mode(RaEngineHandle* handle, const char* mode);
void ra_set_app_blocked(RaEngineHandle* handle, const char* app, int blocked);
void ra_set_app_in_blocked(RaEngineHandle* handle, const char* app, int blocked);
char* ra_apply_firewall_rules(RaEngineHandle* handle);
void ra_mark_all_alerts_read(RaEngineHandle* handle);
void ra_set_snooze(RaEngineHandle* handle, int snooze);
void ra_set_data_plan_limit(RaEngineHandle* handle, uint64_t limit_bytes);
void ra_set_app_data_limit(RaEngineHandle* handle, const char* app, uint64_t limit_bytes);
void ra_reset_data_usage(RaEngineHandle* handle);
void ra_set_incognito(RaEngineHandle* handle, int incognito);
void ra_set_paused(RaEngineHandle* handle, int paused);
void ra_clear_history(RaEngineHandle* handle);
void ra_set_device_alias(RaEngineHandle* handle, const char* mac, const char* alias);

#ifdef __cplusplus
}
#endif
