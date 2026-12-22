#pragma once

#include "version.h"

#include "esphome/core/defines.h"
#include "esphome/core/component.h"
#include "esphome/core/helpers.h"
#include "esphome/core/preferences.h"
#include "esphome/components/esp32_ble_client/ble_client_base.h"
#include "esphome/components/esp32_ble_tracker/esp32_ble_tracker.h"
#ifdef USE_TIME
#include "esphome/components/time/real_time_clock.h"
#endif

#include <esp_gap_ble_api.h>
#include <esp_gattc_api.h>

#include <map>
#include <string>
#include <vector>

#include "truma_core.h"

namespace esphome {
namespace truma_inetx {

namespace espbt = esphome::esp32_ble_tracker;

class TrumaInetX;

// Anything that wants bus values: sensors, switches, the climate entity...
class TrumaListener {
 public:
  virtual ~TrumaListener() = default;
  void set_parent(TrumaInetX *parent) { this->parent_ = parent; }
  void set_key(const std::string &topic, const std::string &param, uint16_t address) {
    this->topic_ = topic;
    this->param_ = param;
    this->address_ = address;
  }
  // Status-only entities (connected, pairing, status text) set a type instead.
  void set_status_type(uint8_t type) { this->status_type_ = type; }
  // n-th bus device (ascending address) publishing this topic, e.g. the second
  // gas bottle. 0 = use address_ instead.
  void set_instance(uint8_t instance) { this->instance_ = instance; }
  uint8_t instance() const { return this->instance_; }
  const std::string &topic() const { return this->topic_; }
  uint16_t address() const { return this->address_; }

  virtual bool wants(uint16_t src, const std::string &topic, const std::string &param) const;
  virtual void on_value(uint16_t src, const truma_inetx_proto::CborValue &value) {}
  virtual void on_status() {}
  // Re-publish from the bus (after a reconnect).
  virtual void refresh();

 protected:
  TrumaInetX *parent_{nullptr};
  std::string topic_;
  std::string param_;
  uint16_t address_{0};
  uint8_t status_type_{0};
  uint8_t instance_{0};
};

enum StatusType : uint8_t {
  STATUS_NONE = 0,
  STATUS_CONNECTED = 1,
  STATUS_PAIRED = 2,
  STATUS_PAIRING_MODE = 3,
  STATUS_TEXT = 4,
  STATUS_VERSION = 6,
  STATUS_LAST_DISCONNECT = 7,
  STATUS_LINK_PARAMS = 8,
};

// The ESPHome BLE client, kept thin: it only decides which advertisement to
// connect to and forwards every event to the hub. It is a separate component
// because BLEClientBase switches its own loop() off while idle.
class TrumaBleClient : public esp32_ble_client::BLEClientBase {
 public:
  void set_hub(TrumaInetX *hub) { this->hub_ = hub; }
  bool parse_device(const espbt::ESPBTDevice &device) override;
  bool gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                           esp_ble_gattc_cb_param_t *param) override;
  void gap_event_handler(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param) override;
  // Look a characteristic up in every discovered service (the service UUID
  // differs between panel models).
  esp32_ble_client::BLECharacteristic *find_characteristic(const espbt::ESPBTUUID &chr, bool log_services);

 protected:
  TrumaInetX *hub_{nullptr};
};

class TrumaInetX : public Component, public truma_inetx_proto::TransportIO {
 public:
  TrumaInetX();

  void setup() override;
  void on_shutdown() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::AFTER_BLUETOOTH; }

  void set_client(TrumaBleClient *client) { this->client_ = client; }
  void set_user_name(const std::string &name) { this->session_.identity.user_name = name; }
  // device_name: when given (not empty) it is registered with the panel as the device's name and we answer
  // the panel's parameter-discovery request. Missing or empty: nothing changes.
  void set_device_name(const std::string &name) {
    if (name.empty())
      return;
    this->session_.identity.user_name = name;
    this->session_.answer_param_discovery = true;
  }
  void set_pairing_timeout(uint32_t ms) { this->pairing_timeout_ = ms; }
  void set_log_parameters(bool b) { this->session_.log_params = b; }
  void set_privacy(bool b) { this->privacy_ = b; }
  void set_german(bool b) { this->german_ = b; }
  void set_supervision_timeout(uint32_t ms) { this->supervision_timeout_ms_ = ms; }
  // Test options (issue #1): wait after boot before the first connection, so the
  // panel has dropped the old link; and disconnect cleanly before a restart.
  void set_startup_delay(uint32_t ms) { this->startup_delay_ms_ = ms; }
  void set_disconnect_on_shutdown(bool on) { this->disconnect_on_shutdown_ = on; }
  void set_time_sync(bool b) { this->time_sync_ = b; }
  // Restart the session when the panel acknowledges a write and never applies it.
  void set_verify_writes(bool b) { this->session_.verify_writes = b; }
  // Write the Home Assistant time into the panel clock and check the result.
  void sync_panel_time();
  bool german() const { return this->german_; }
  // Pick the text for the configured language.
  const char *tr(const char *en, const char *de) const { return this->german_ ? de : en; }
#ifdef USE_TIME
  void set_time(time::RealTimeClock *t) { this->time_ = t; }
#endif
  void register_listener(TrumaListener *l) {
    this->listeners_.push_back(l);
    if (l->instance() != 0)
      this->instance_publishers_[l->topic()] = 0;
  }
  // Address of the n-th (1-based) bus device that publishes anything under the
  // topic, in ascending address order; 0 if there is none (yet).
  uint16_t nth_publisher(const std::string &topic, uint8_t n) const;

  // --- user actions (buttons / lambdas) ----------------------------------
  void start_pairing();

  void unpair();
  void reconnect();
  void dump_bus();
  // Warn if the YAML expects the heater at 0x0201 but it sits elsewhere.
  void check_heater_address_();
  // Diagnostics: log every parameter message in full for a while.
  void log_raw(uint32_t ms = 120000);
  void request_measurements() { this->session_.request_measurements(); }
  bool write_param(const std::string &topic, const std::string &param, int32_t value, uint16_t address = 0);
  bool write_param_text(const std::string &topic, const std::string &param, const std::string &value,
                        uint16_t address = 0);
  // Write `first`, and `then` only once the device has applied `first`.
  bool write_param_then(const std::string &topic, const std::string &param, int32_t value, uint16_t address,
                        const std::string &then_topic, const std::string &then_param, int32_t then_value,
                        uint16_t then_address);
  // write_param for entities that set a step or level: switches the function
  // on first where the appliance ignores a step while it is off.
  //  - WaterHeating.<step> with hot water off: Active=1 first, the step once
  //    the heater reports on/ready (a step sent earlier leaves a Combi stuck
  //    in "ready").
  //  - AirCirculation.FanLevel in ventilation (RoomClimate.Mode 5) with air
  //    circulation off: AirCirculation.Active=1 first, or the level is ignored.
  // Verified on a Combi 6 by WomoNET/ha-truma-inetx.
  bool write_step(const std::string &topic, const std::string &param, int32_t value, uint16_t address = 0);

  // --- state for entities ------------------------------------------------
  const truma_inetx_proto::CborValue *get_value(const std::string &topic, const std::string &param, uint16_t address = 0) const {
    return this->session_.bus.get(topic, param, address);
  }
  bool is_connected() const { return this->session_.running(); }
  bool is_paired() const { return !this->bonds_.empty(); }
  bool is_pairing() const { return this->pairing_; }
  const std::string &status_text() const { return this->status_; }
  const std::string &last_disconnect() const { return this->last_disconnect_; }
  const std::string &link_params() const { return this->link_params_; }

  // --- called by TrumaBleClient ------------------------------------------
  bool accept_advertisement(const espbt::ESPBTDevice &device);
  void connect_declined();
  void on_gattc_event(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if, esp_ble_gattc_cb_param_t *param);
  void on_gap_event(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param);

  // --- truma_inetx_proto::TransportIO -------------------------------------------------
  bool gatt_write(truma_inetx_proto::Channel ch, const uint8_t *data, size_t len, bool with_response) override;

 protected:
  enum class Link : uint8_t { NO_BLE, WAIT_ADV, CONNECTING, ENCRYPTING, SUBSCRIBING, SESSION };
  // Pairing candidates: an armed panel advertises without a name, an idle one
  // puts its name in the scan response. Tracked per (rotating) address.
  struct Candidate {
    uint32_t first_seen;
    uint32_t last_seen;
    uint8_t count;
    bool named;
    uint32_t retry_after;  // after a refusal/failure, wait before trying again
  };
  struct Bond {
    uint8_t addr[6];
    uint8_t irk[16];
    bool has_irk;
    uint8_t id_addr[6];
    uint8_t id_type;
  };

  void ble_ready_();
  void load_bonds_();
  void remove_bonds_();
  bool is_our_panel_(const uint8_t addr[6], const std::string &name) const;
  void set_link_(Link l);
  void try_subscribe_();
  esp32_ble_client::BLECharacteristic *find_char_(const char *uuid);
  void register_notify_(uint16_t char_handle);
  void write_cccd_(uint16_t char_handle);
  void link_up_();
  void link_down_(const char *reason);
  // Restart the Truma session over the existing BLE link. The panel does not
  // accept a new connection after a disconnect until it is power-cycled, so
  // the ESP never drops a working link on its own.
  void soft_restart_(const char *reason);
  // Ask for a longer supervision timeout once the session runs.
  void request_robust_conn_params_();
  void read_link_params_();
  void write_panel_time_();
  void auto_sync_time_();
  void check_panel_time_(const truma_inetx_proto::CborValue &v);
  void record_disconnect_(uint8_t hci_reason);
  std::string now_text_();
  const char *session_state_text_() const;
  void drop_link_(const char *reason);
  void update_status_();
  void notify_status_();

  TrumaBleClient *client_{nullptr};
  truma_inetx_proto::Transport transport_;
  truma_inetx_proto::Session session_;
  std::vector<TrumaListener *> listeners_;
  // Topics with instance-selected entities -> how many publishers were seen.
  std::map<std::string, uint8_t> instance_publishers_;
  uint8_t count_publishers_(const std::string &topic) const;
  ESPPreferenceObject pref_;
#ifdef USE_TIME
  time::RealTimeClock *time_{nullptr};
#endif

  bool ble_ready_done_{false};
  std::vector<Bond> bonds_;
  bool pairing_{false};
  bool privacy_{false};
  bool german_{false};
  uint32_t supervision_timeout_ms_{20000};
  uint32_t startup_delay_ms_{0};
  bool disconnect_on_shutdown_{false};
  uint32_t last_startup_wait_log_{0};
  bool time_sync_{true};
  // Clock sync: check the panel's next "HH:MM" report after a write.
  uint32_t time_check_from_{0};
  uint32_t time_check_until_{0};
  uint8_t time_rewrites_{0};
  bool time_rejected_{false};
  // The heater and the panel send each temperature twice, 0.3 s apart and
  // 0.4 degC apart (no field tells them apart). Hold every update briefly and
  // pass on only the last value of such a pair.
  struct PendingUpdate {
    uint16_t src;
    std::string topic;
    std::string param;
    truma_inetx_proto::CborValue value;
    uint32_t due;
  };
  std::map<std::string, PendingUpdate> pending_updates_;
  void flush_updates_(uint32_t now, bool all);
  bool status_is_countdown_{false};
  std::string last_disconnect_{"-"};
  std::string link_params_{"-"};
  bool soft_restart_pending_{false};
  uint32_t soft_restarts_{0};
  // Session restarts in a row without reaching a running session. The panel
  // sometimes stops acknowledging frames on a link for good; then only a
  // fresh link helps (seen with panel 3.5.38, 105 restarts in a row).
  uint8_t soft_restarts_unready_{0};
  uint32_t session_since_{0};
  std::map<uint64_t, Candidate> candidates_;
  uint64_t current_addr_{0};
  std::string current_name_;
  std::string panel_name_;  // name of the bonded panel, persisted
  ESPPreferenceObject name_pref_;
  uint32_t pairing_started_{0};
  uint32_t last_nameless_at_{0};
  // Diagnostics for the pairing window
  uint16_t seen_named_{0};
  uint16_t seen_nameless_{0};
  std::map<uint64_t, uint32_t> adv_log_;  // last time each Truma address was logged
  // Addresses of our panel: when each was last heard, and when a connect to it
  // last failed. After a bond/disconnect the panel can keep advertising an
  // address it no longer accepts connections on ("phantom", 0x3E forever)
  // while it also advertises a live one -- so rotate away from failures.
  std::map<uint64_t, uint32_t> ours_seen_;
  std::map<uint64_t, uint32_t> fail_at_;
  uint64_t last_failed_addr_{0};
  uint32_t pairing_until_{0};
  uint32_t pairing_timeout_{120000};

  Link link_{Link::NO_BLE};
  uint32_t link_since_{0};
  uint32_t next_connect_ok_{0};
  uint8_t failures_{0};
  uint8_t auth_failures_{0};
  uint32_t last_unpaired_log_{0};
  bool session_was_running_{false};

  bool encrypted_{false};
  bool services_ready_{false};
  uint16_t cmd_handle_{0};
  uint16_t data_w_handle_{0};
  uint16_t data_r_handle_{0};
  uint16_t notify_pending_{0};     // characteristic whose CCCD we are waiting for
  uint16_t cccd_pending_{0};       // its descriptor handle
  uint32_t notify_since_{0};
  bool cccd_written_by_us_{false};
  uint8_t notify_done_{0};

  std::string status_;
  uint32_t last_status_check_{0};
  bool last_connected_{false};
  bool last_paired_{false};
  bool last_pairing_{false};
};

}  // namespace truma_inetx
}  // namespace esphome
