import dbus, time
bus = dbus.SystemBus()
obj = bus.get_object("org.freedesktop.Avahi", "/")
server = dbus.Interface(obj, "org.freedesktop.Avahi.Server")
idx = dbus.Interface(obj, "org.freedesktop.Avahi.Server2").GetNetworkInterfaceIndexByName("eth0")
print("eth0 index:", idx)
# Address only
g = dbus.Interface(bus.get_object("org.freedesktop.Avahi", server.EntryGroupNew()), "org.freedesktop.Avahi.EntryGroup")
try:
    g.AddAddress(dbus.Int32(idx), dbus.Int32(0), dbus.UInt32(0), "probe2.local", "172.17.0.2")
    print("AddAddress alone ok")
    g.Commit()
except Exception as e:
    print("AddAddress alone error:", e)
time.sleep(1)
try:
    print("ResolveHostName:", server.ResolveHostName(dbus.Int32(idx), dbus.Int32(0), "probe2.local", dbus.Int32(0), dbus.UInt32(0)))
except Exception as e:
    print("ResolveHostName error:", e)
g.Reset(); g.Free()
