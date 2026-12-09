from Registry import Registry
def read_run_keys(hive_path, key_paths):
    reg = Registry.Registry(hive_path)
    found = []
    for kp in key_paths:
        try:
            key = reg.open(kp)
        except Registry.RegistryKeyNotFoundException:
            continue
        for v in key.values():
            found.append({"key": kp, "name": v.name(), "data": str(v.value())})
    return found