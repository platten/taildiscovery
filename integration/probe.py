import dbus, traceback
bus = dbus.SystemBus()
obj = bus.get_object("org.freedesktop.Avahi", "/org/freedesktop/Avahi")
for iface, method, args in [
    ("org.freedesktop.Avahi.Server", "GetVersionString", ()),
    ("org.freedesktop.Avahi.Server", "GetAPIVersion", ()),
    ("org.freedesktop.Avahi.Server", "GetHostName", ()),
    ("org.freedesktop.Avahi.Server", "GetNetworkInterfaceIndexByName", ("eth0",)),
    ("org.freedesktop.Avahi.Server2", "GetNetworkInterfaceIndexByName", ("eth0",)),
]:
    try:
        print(iface, method, "->", getattr(dbus.Interface(obj, iface), method)(*args))
    except Exception as e:
        print(iface, method, "ERROR:", e)
