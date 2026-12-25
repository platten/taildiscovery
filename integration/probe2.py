import dbus, time
bus = dbus.SystemBus()
obj = bus.get_object("org.freedesktop.Avahi", "/")
server = dbus.Interface(obj, "org.freedesktop.Avahi.Server")
idx = dbus.Interface(obj, "org.freedesktop.Avahi.Server2").GetNetworkInterfaceIndexByName("eth0")
print("eth0 index:", idx)
group_path = server.EntryGroupNew()
print("group:", group_path)
group = dbus.Interface(bus.get_object("org.freedesktop.Avahi", group_path), "org.freedesktop.Avahi.EntryGroup")
# AddService only, no AddAddress
group.AddService(dbus.Int32(idx), dbus.Int32(0), dbus.UInt32(0), "probe1", "_http._tcp", "local", "probe1.local", dbus.UInt16(51823), dbus.Array([], signature="ay"))
group.Commit()
# AddAddress in a SEPARATE group
addr_group_path = server.EntryGroupNew()
addr_group = dbus.Interface(bus.get_object("org.freedesktop.Avahi", addr_group_path), "org.freedesktop.Avahi.EntryGroup")
try:
    addr_group.AddAddress(dbus.Int32(idx), dbus.Int32(0), dbus.UInt32(0), "probe1.local", "172.17.0.2")
    print("AddAddress (separate group) ok")
    addr_group.Commit()
except Exception as e:
    print("AddAddress (separate group) error:", e)
time.sleep(1)
# Resolve the service via D-Bus
try:
    r = server.ResolveService(dbus.Int32(idx), dbus.Int32(0), "probe1", "_http._tcp", "local", dbus.Int32(0), dbus.UInt32(0))
    print("ResolveService:", r)
except Exception as e:
    print("ResolveService error:", e)
# Resolve the host name
try:
    h = server.ResolveHostName(dbus.Int32(idx), dbus.Int32(0), "probe1.local", dbus.Int32(0), dbus.UInt32(0))
    print("ResolveHostName:", h)
except Exception as e:
    print("ResolveHostName error:", e)
group.Reset(); group.Free()
