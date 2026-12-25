import dbus
bus = dbus.SystemBus()
obj = bus.get_object("org.freedesktop.Avahi", "/org/freedesktop/Avahi")
iface = dbus.Interface(obj, "org.freedesktop.DBus.Introspectable")
data = iface.Introspect()
print(data[:3000])
