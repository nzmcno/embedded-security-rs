//! Names of settings that are not evaluated, as of the hostap commit in the
//! README. Testing options are left out, so they count as unknown.
//!
//! The lists are texts of names separated by white space, which need less memory
//! than arrays of strings.

/// Settings of hostapd that concern security but are not judged.
pub(crate) const HOSTAPD_NOT_JUDGED: &str = "
    acct_server_ca_cert acct_server_client_cert acct_server_private_key
    acct_server_private_key_passwd acct_server_type ap_settings auth_server_ca_cert
    auth_server_client_cert auth_server_private_key auth_server_private_key_passwd
    auth_server_type ca_cert check_cert_subject check_crl check_crl_strict dh_file
    discard_unencrypted_eapol dpp_configurator_connectivity dpp_connector dpp_controller
    dpp_csign dpp_netaccesskey dpp_relay_port dump_msk_file eap_fast_prov
    eap_authenticator eap_peap_crypto_binding eap_server eap_server_erp eap_sim_db eap_teap_auth
    eap_user_file eppke_unauth extra_cred ft_psk_generate_local imsi_privacy_key
    macsec_integ_only macsec_policy macsec_replay_protect mka_cak mka_ckn multi_ap
    multi_ap_backhaul_ssid multi_ap_backhaul_wpa_passphrase multi_ap_backhaul_wpa_psk
    openssl_ciphers openssl_ecdh_curves openssl_sigalgs pac_opaque_encr_key pasn_noauth
    pbc_in_m1 private_key private_key2 private_key_passwd private_key_passwd2 r0kh r1kh
    radius_das_client radius_das_port radius_das_require_event_timestamp
    radius_das_require_message_authenticator radius_require_message_authenticator
    radius_server_clients rsn_override_key_mgmt
    rsn_override_key_mgmt_2 rsn_override_mfp rsn_override_mfp_2 rsn_override_pairwise
    rsn_override_pairwise_2 rsn_testing rxkh_file sae_accept_h2e_without_use sae_groups
    sae_pw_id_key security_profiles server_cert server_cert2 skip_cred_build tls_flags
    upnp_iface wps_cred_add_sae wps_cred_processing wps_independent wps_nfc_dev_pw
    wps_nfc_dev_pw_id wps_nfc_dh_privkey wps_nfc_dh_pubkey";

/// Settings of hostapd without influence on the judgement. The README explains
/// `auth_algs` and the MAC address filters. A name with `*` at its end stands for
/// all names that begin like this.
pub(crate) const HOSTAPD_NEUTRAL: &str = "
    acs_* afc_* airtime_* eht_* he_* hs20* reg_* tx_queue_* vht_* wme_ac_* wmm_ac_*
    accept_mac_file access_network_type acct_server_addr acct_server_addr_replace
    acct_server_port afcd_sock allow_cross_connection anqp_3gpp_cell_net anqp_domain_id
    anqp_elem anti_clogging_threshold ap_max_inactivity ap_table_expiration_time
    ap_table_max_size asra assoc_frame_encryption assoc_sa_query_max_timeout
    assoc_sa_query_retry_timeout assocresp_elements auth_algs auth_server_addr
    auth_server_addr_replace auth_server_port basic_rates beacon_int beacon_prot
    beacon_rate bridge bridge_hairpin bridge_multicast_to_unicast broadcast_deauth
    bss_load_update_period bss_max_idle bss_require_eht bss_transition bssid
    chan_util_avg_period chanlist channel channel_usage civic coloc_intf_reporting
    config_id country3 country_code crl_reload_interval dbe_bandwidth dbe_punct_bitmap
    debug deny_mac_file device_name device_type dhcp_rapid_commit_proxy dhcp_relay_port
    dhcp_server dhcp_server_port disable_11ac disable_11ax disable_11be disable_11bn
    disable_11n disable_dgaf disable_pmksa_caching disassoc_low_ack domain_name
    dpp_extra_conf_req_name dpp_extra_conf_req_value dpp_mud_url dpp_name
    dpp_netaccesskey_expiry dpp_pfs driver_params dtim_period dump_file dynamic_vlan
    eap_fast_a_id eap_fast_a_id_info eap_message eap_reauth_period
    eap_sim_aka_fast_reauth_limit eap_sim_aka_result_ind eap_sim_db_timeout eap_sim_id
    eap_teap_id eap_teap_method_sequence eap_teap_separate_result
    eap_using_authentication_frames eapol_key_index_workaround eapol_version edmg_channel
    enable_background_radar enable_dscp_policy_capa enable_edmg erp_domain
    erp_send_reauth_start esr ext_capa ext_capa_mask extended_key_id fils_cache_id
    fils_dh_group fils_discovery_max_interval fils_discovery_min_interval
    fils_hlp_wait_time fils_realm fragm_threshold fragment_size freqlist friendly_name
    fst_group_id fst_llt fst_priority ft_over_ds ft_r0_key_lifetime ftm_initiator
    ftm_responder gas_address3 gas_comeback_delay gas_frag_limit gas_max_peers
    group_mgmt_cipher hessid ht_capab ht_vht_twt_responder hw_mode i2r_lmr_policy
    iapp_interface ieee80211ac ieee80211ax ieee80211be ieee80211bn ieee80211d ieee80211h
    ieee80211n ignore_broadcast_ssid internet interworking ipaddr_type_availability
    known_sta_identification lci local_pwr_constraint logger_stdout logger_stdout_level
    logger_syslog logger_syslog_level macaddr_acl macsec_csindex macsec_icv_indicator
    macsec_offload macsec_port macsec_replay_window manage_p2p manufacturer
    manufacturer_url max_acceptable_idle_period max_auth_rounds max_auth_rounds_short
    max_listen_interval max_num_sta mbo mbo_cell_data_conn_pref mbssid mbssid_index
    mbssid_max member_of_colocated_6ghz_ess min_tx_power mka_priority mld_addr mld_ap
    mlo_require_pmf mobility_domain model_description model_name model_number model_url
    multi_ap_client_disallow multi_ap_profile multi_ap_vlanid multicast_to_unicast
    na_mcast_to_ucast nai_realm nas_identifier network_auth_type no_auth_if_seen_on
    no_disconnect_on_group_keyerror no_probe_resp_if_max_sta no_probe_resp_if_seen_on
    notify_mgmt_frames obss_interval oce ocsp_stapling_response
    ocsp_stapling_response_multi okc os_version owe_groups owe_ptk_workaround
    owe_transition_bssid owe_transition_ifname owe_transition_ssid own_ip_addr
    pac_key_lifetime pac_key_refresh_time pasn_comeback_after pasn_groups pbss
    peer_to_peer_twt peerkey per_sta_vif pmk_r1_push pmksa_caching_privacy preamble
    proxy_arp punct_acs_threshold punct_bitmap pwd_group qos_map_set r0_key_lifetime
    r1_key_holder r1_max_key_lifetime radius_acct_interim_interval radius_acct_req_attr
    radius_auth_req_attr radius_client_addr radius_client_dev radius_das_time_window
    radius_req_attr_sqlite radius_request_cui radius_retry_primary_interval
    radius_server_acct_log radius_server_acct_port radius_server_auth_port
    radius_server_ipv6 reassociation_deadline require_eht require_he require_ht require_uhr
    require_vht rkh_neg_timeout rkh_pos_timeout rkh_pull_retries rkh_pull_timeout rnr
    roaming_consortium rrb_filter_known rrm_beacon_report rrm_link_measurement_report
    rrm_neighbor_report rsn_override_mlo_compat rsn_override_omit_rsnxe rsn_preauth
    rsn_preauth_interfaces rssi_ignore_probe_request rssi_reject_assoc_rssi
    rssi_reject_assoc_timeout rts_threshold sae_anti_clogging_threshold
    sae_confirm_immediate sae_pw_id_num sae_pwe sae_require_mfp sae_sync sae_track_password
    send_probe_response serial_number server_id skip_inactivity_poll spectrum_mgmt_required
    spp_amsdu ssid2 ssid_list_activated ssid_protection start_disabled stationary_ap
    supported_rates tdls_prohibit tdls_prohibit_chan_switch time_advertisement time_zone
    tls_session_lifetime tnc track_sta_max_age track_sta_max_num transition_disable
    uapsd_advertisement_enabled uesa unsol_bcast_probe_resp_interval upc urnm_mfpr
    urnm_mfpr_x20 use_driver_iface_addr use_pae_group_addr use_sta_nsts utf8_ssid uuid
    vendor_elements vendor_vht venue_group venue_name venue_type venue_url vlan_bridge
    vlan_file vlan_naming vlan_tagged_interface wds_bridge wds_sta wep_default_key
    wep_rekey_period wme_enabled wmm_enabled wnm_sleep_mode wnm_sleep_mode_no_keys
    wowlan_triggers wpa_deny_ptk0_rekey wpa_disable_eapol_key_retries wpa_gmk_rekey
    wpa_group_rekey wpa_group_update_count wpa_pairwise_update_count wpa_ptk_rekey
    wpa_strict_rekey wps_application_ext wps_pin_requests wps_rf_bands";

/// Global settings of wpa_supplicant that concern security but are not judged.
pub(crate) const GLOBAL_NOT_JUDGED: &str = "
    ap_isolate cert_in_cb config_methods dik dpp_config_processing
    ext_password_backend openssl_ciphers
    p2p_6ghz_disable p2p_add_cli_chan p2p_assisted_dfs_chan_enable p2p_bootstrap_methods
    p2p_chan_switch_req_enable p2p_cli_probe p2p_comeback_after p2p_device_persistent_mac_addr
    p2p_device_random_mac_addr p2p_disabled p2p_go_ctwindow p2p_go_edmg
    p2p_go_freq_change_policy p2p_go_he p2p_go_ht40 p2p_go_intent p2p_go_max_inactivity
    p2p_go_vht p2p_group_idle p2p_ignore_shared_freq p2p_interface_random_mac_addr
    p2p_intra_bss p2p_listen_channel p2p_listen_reg_class p2p_no_go_freq p2p_no_group_iface
    p2p_oper_channel p2p_oper_reg_class p2p_optimize_listen_chan p2p_pasn_type
    p2p_passphrase_len p2p_pref_chan p2p_reg_info p2p_search_delay p2p_ssid_postfix
    p2p_twt_power_mgmt
    pbc_in_m1 pcsc_pin
    rsn_overriding sae_check_mfp sae_groups security_profiles wps_cred_add_sae
    wps_cred_processing wps_nfc_dev_pw wps_nfc_dev_pw_id wps_nfc_dh_privkey
    wps_nfc_dh_pubkey";

/// Global settings of wpa_supplicant without influence on the judgement.
pub(crate) const GLOBAL_NEUTRAL: &str = "
    tx_queue_* wmm_ac_*
    access_network_type ap_assocresp_elements ap_scan ap_vendor_elements auto_uuid autoscan
    beacon_int bgscan bss_expiration_age bss_expiration_scan_count bss_max_count
    coloc_intf_reporting country device_name device_type dik_cipher disable_btm
    disable_op_classes_80_80_mhz disable_scan_offload disassoc_imminent_rssi_threshold
    disassoc_low_ack dot11RSNAConfigPMKLifetime dot11RSNAConfigPMKReauthThreshold
    dot11RSNAConfigSATimeout dot11RSNASAERetransPeriod dpp_connector_privacy_default
    dpp_extra_conf_req_name dpp_extra_conf_req_value dpp_mud_url dpp_name driver_param
    dtim_period eapol_version extended_key_id external_sim fast_reauth filter_rssi
    filter_ssids freq_list fst_group_id fst_llt fst_priority ft_prepend_pmkid ftm_initiator
    ftm_responder gas_address3 gas_rand_addr_lifetime gas_rand_mac_addr
    go_access_network_type go_internet go_interworking go_venue_group go_venue_type hessid
    hs20 ignore_old_scan_res initial_freq_list ip_addr_end ip_addr_go
    ip_addr_mask ip_addr_start key_mgmt_offload mac_addr manufacturer max_num_sta
    max_peer_links mbo_cell_capa mesh_fwding mesh_max_inactivity mld_force_single_link
    model_name model_number no_ctrl_interface non_pref_chan oce okc os_version osu_dir pasn_groups
    passive_scan pcsc_reader persistent_reconnect pr_pasn_type pr_preferred_role
    preassoc_mac_addr rand_addr_lifetime reassoc_same_bss_optim sae_pmkid_in_assoc sae_pwe
    scan_cur_freq scan_res_valid_for_connect sched_scan_interval sched_scan_plans
    sched_scan_start_delay sec_device_type serial_number tdls_external_control
    twt_requester user_mpm uuid wfa_gen_capa wfa_gen_capa_supp wowlan_disconnect_on_deinit
    wowlan_triggers wpa_rsc_relaxation wps_priority wps_vendor_ext_m1";

/// Settings of a network block that concern security but are not judged.
pub(crate) const NETWORK_NOT_JUDGED: &str = "
    altsubject_match2 ca_cert2_id ca_cert_id ca_cert_id2 check_cert_subject2
    domain_match2 domain_suffix_match2 dpp_connector dpp_csign dpp_netaccesskey dpp_pp_key
    eap_over_auth_frame machine_altsubject_match machine_ca_cert machine_ca_cert_id
    machine_ca_path machine_check_cert_subject machine_domain_match
    machine_domain_suffix_match machine_password machine_phase2 machine_subject_match
    macsec_integ_only macsec_policy macsec_replay_protect mixed_cell mka_cak mka_ckn
    openssl_ciphers openssl_ecdh_curves openssl_sigalgs p2p2_client_list p2p_client_list
    pac_file psk_list rsn_overriding security_profiles subject_match2";

/// Settings of a network block without influence on the judgement.
pub(crate) const NETWORK_NEUTRAL: &str = "
    acs alt_sae_password_ids always_use_proxy_arp ampdu_density ampdu_factor
    ap_max_inactivity auth_alg beacon_int beacon_prot bg_scan_period bgscan
    bssid_accept bssid_blacklist bssid_hint bssid_ignore bssid_whitelist cert2_id cert_id cert_id2
    client_cert client_cert2 disable_eht disable_he disable_ht disable_ht40 disable_ldpc
    disable_max_amsdu disable_pmksa_caching disable_sgi disable_uhr disable_vht
    dot11MeshConfirmTimeout dot11MeshHoldingTimeout dot11MeshMaxRetries
    dot11MeshRetryTimeout dpp_connector_privacy dpp_netaccesskey_expiry dpp_pfs
    drop_unicast_ip_in_l2_multicast dtim_period eap_workaround eapol_flags edmg_channel
    enable_4addr_mode enable_edmg engine engine2 engine2_id engine_id engine_id2 erp fils_dh_group
    fixed_freq fragment_size freq_list frequency ft_eap_pmksa_caching go_dik_id
    go_p2p_dev_addr group_mgmt group_rekey he ht ht40 ht40_intolerant ht_mcs id_str
    ignore_broadcast_ssid imsi_identity imsi_privacy_attr imsi_privacy_cert key2_id key_id key_id2
    mac_addr mac_value machine_cert_id machine_client_cert machine_engine machine_engine_id
    machine_identity machine_key_id machine_ocsp machine_pin machine_private_key
    machine_private_key_passwd macsec_csindex macsec_icv_indicator macsec_offload
    macsec_port macsec_replay_window max_idle max_oper_chwidth mem_only_psk
    mesh_basic_rates mesh_fwding mesh_rssi_threshold mka_priority multi_ap_backhaul_sta
    multi_ap_profile no_auto_peer ocsp ocsp2 owe_group owe_ptk_workaround
    pasn_groups pbss pcsc peerkey pin pin2 pmksa_privacy
    private_key private_key2_passwd private_key_passwd proactive_key_caching
    roaming_consortium_selection rx_stbc sae_password_id sae_password_id_change sae_pk
    sae_pwe scan_freq scan_ssid sim_num ssid_protection transition_disable tx_stbc
    update_identifier vht vht_capa vht_capa_mask vht_center_freq1 vht_center_freq2
    vht_rx_mcs_nss_1 vht_rx_mcs_nss_2 vht_rx_mcs_nss_3 vht_rx_mcs_nss_4 vht_rx_mcs_nss_5
    vht_rx_mcs_nss_6 vht_rx_mcs_nss_7 vht_rx_mcs_nss_8 vht_tx_mcs_nss_1 vht_tx_mcs_nss_2
    vht_tx_mcs_nss_3 vht_tx_mcs_nss_4 vht_tx_mcs_nss_5 vht_tx_mcs_nss_6 vht_tx_mcs_nss_7
    vht_tx_mcs_nss_8 wep_tx_keyidx wpa_deny_ptk0_rekey wpa_ptk_rekey wps_disabled dh_file dh_file2
    machine_dh_file
";

/// Whether `names` contains this name.
pub(crate) fn contains(names: &str, name: &[u8]) -> bool {
    names
        .split_ascii_whitespace()
        .any(|listed| match listed.strip_suffix('*') {
            Some(start) => name.starts_with(start.as_bytes()),
            None => name == listed.as_bytes(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_names_and_beginnings() {
        assert!(contains(HOSTAPD_NEUTRAL, b"channel"));
        assert!(!contains(HOSTAPD_NEUTRAL, b"channe"));
        assert!(!contains(HOSTAPD_NEUTRAL, b"channels"));
        assert!(!contains(HOSTAPD_NEUTRAL, b"Channel"));
        assert!(!contains(HOSTAPD_NEUTRAL, b"channel "));
        assert!(!contains(HOSTAPD_NEUTRAL, b""));
        assert!(contains(HOSTAPD_NEUTRAL, b"wmm_ac_bk_cwmin"));
        assert!(contains(HOSTAPD_NOT_JUDGED, b"eap_user_file"));
        assert!(contains(NETWORK_NEUTRAL, b"scan_ssid"));
        assert!(contains(GLOBAL_NEUTRAL, b"country"));
    }

    #[test]
    fn a_name_is_in_one_list_only() {
        for (first, second) in [
            (HOSTAPD_NOT_JUDGED, HOSTAPD_NEUTRAL),
            (GLOBAL_NOT_JUDGED, GLOBAL_NEUTRAL),
            (NETWORK_NOT_JUDGED, NETWORK_NEUTRAL),
        ] {
            for name in first.split_ascii_whitespace() {
                assert!(!contains(second, name.as_bytes()), "{name}");
            }
            for name in second.split_ascii_whitespace() {
                assert!(!contains(first, name.as_bytes()), "{name}");
            }
        }
    }

    #[test]
    fn a_name_is_in_its_list_once() {
        for list in [
            HOSTAPD_NOT_JUDGED,
            HOSTAPD_NEUTRAL,
            GLOBAL_NOT_JUDGED,
            GLOBAL_NEUTRAL,
            NETWORK_NOT_JUDGED,
            NETWORK_NEUTRAL,
        ] {
            for name in list.split_ascii_whitespace() {
                let same = list.split_ascii_whitespace().filter(|other| *other == name);
                assert_eq!(same.count(), 1, "{name}");
            }
        }
    }

    /// Version 2.9 spells four names in another way, and `osu_dir` is gone since 2.12.
    #[test]
    fn names_of_older_versions() {
        assert!(contains(GLOBAL_NEUTRAL, b"osu_dir"));
        assert!(contains(NETWORK_NOT_JUDGED, b"ca_cert2_id"));
        for name in [&b"cert2_id"[..], b"engine2_id", b"key2_id"] {
            assert!(contains(NETWORK_NEUTRAL, name), "{name:?}");
        }
    }

    #[test]
    fn settings_of_wifi_direct_are_known_one_by_one() {
        assert!(contains(GLOBAL_NOT_JUDGED, b"p2p_go_intent"));
        assert!(contains(NETWORK_NOT_JUDGED, b"p2p_client_list"));
        for list in [GLOBAL_NOT_JUDGED, GLOBAL_NEUTRAL] {
            assert!(!contains(list, b"p2p_go_intend"));
        }
    }
}
