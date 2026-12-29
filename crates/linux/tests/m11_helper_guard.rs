use climax_linux::helper_profile;

#[test]
fn m09_simulated_helper_rejects_all_m11_reserved_profiles() {
    for profile in [
        "climax-macos-native-host-user-v1",
        "climax-macos-native-host-user-intel-v1",
        "climax-macos-native-service-user-v1",
        "climax-macos-native-administrative-v1",
        "climax-apple-container-linux-vm-v1",
    ] {
        assert_eq!(
            helper_profile(profile).unwrap_err().to_string(),
            "linux_helper_profile_disabled"
        );
    }
}
