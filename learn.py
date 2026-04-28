from pox.core import core
from pox.lib.packet.arp import arp
import pox.openflow.libopenflow_01 as of
from pox.lib.addresses import EthAddr
from collections import namedtuple
from datetime import datetime
import time
NOW = datetime.now()
TIME = NOW.time()
Table = namedtuple('Table', ['interface', 'time'])

class MacTable():
    def __init__(self, table):
        self.table = table
        self.table_entry = {}
    def __len__(self):
        return len(self.table_entry)
    def __getitem__(self, x):
        return self.table_entry[x]
    def __repr__(self):
        return f'{self.table_entry}'
    def add(self, more_tables, dpid):
        self.dpid = dpid
        loading = {}
        for i in more_tables.keys():
            if not self.table_entry.get(dpid) or i not in self.table_entry.get(dpid):
                loading.setdefault(i, more_tables.get(i))
                self.table_entry.setdefault(dpid, {}).update(loading)
        return self.table_entry
        
table = Table(interface = {}, time=TIME)
mac_table = MacTable(table)

class _Handlers(object):
    def __init__(self):
        core.openflow.addListeners(self)
    def _handle_PacketIn(self, event=None):
        commands = []
        for func in mac_table_funcs:
            command = func(event, mac_table)
            commands.append(True) if command else commands.append(False)

def mac_update(event, mac_table):
    reg_mac, source_port, timestamp, working_dpid = str(event.parsed.src), event.port, datetime.now(), event.dpid
    appended = {reg_mac: source_port}
    table = Table(interface = appended,
                   time=timestamp.time())
    command = mac_table.add(more_tables=table.interface, dpid=working_dpid)
    return mac_table.table_entry

def mac_look_process(event, mac_table):
    msg = of.ofp_flow_mod()
    packet = event.parsed
    if packet.type == packet.IPV6_TYPE:
        return True
    switch_table = mac_table.table_entry.get(event.dpid)
    for mac, port in switch_table.items():
        if mac == packet.dst:
            msg.actions.append(of.ofp_action_output(port=port)) 

def flooding(event, mac_table):
    packet = event.parsed
    msg = of.ofp_flow_mod()
    if packet.dst == 'ff:ff:ff:ff:ff:ff':
        msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
        event.connection.send(msg)
    return (event, mac_table)

def launch():
    core.registerNew(_Handlers)

mac_table_funcs = [mac_update, flooding, mac_look_process]
