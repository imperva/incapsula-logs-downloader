from SyslogClient import SyslogClient


class SyslogClientCustom(SyslogClient):
    def __init__(self, host, port, socket_type, logger, log_hostname="imperva.com", secure=False,
                 timeout=10):
        super().__init__(host, port, socket_type, logger, secure, timeout)
        self.log_hostname = log_hostname
        self.logger.debug("CUSTOM Syslog enabled. Log Hostname: {}".format(log_hostname))

    @property
    def timestamp_field(self):
        return "end"

    def get_hostname(self, message):
        if self.log_hostname != "imperva.com":
            return self.log_hostname
        return super().get_hostname(message)

    def _should_send(self, message):
        return "|Normal|" not in message

    def customize_message(self, message):
        return self.message_customize(message)

    def message_customize(self, msg):
        if msg != '':
            msg = msg.replace("Customer=", "flexString1=")
            msg = msg.replace("cn1=", "flexString2=")
            msg = msg.replace("deviceExternalId=", "cn1=")
            msg = msg.replace("xff=", "cs99=")
            msg = msg.replace("cs4=", "cs98=")
            msg = msg.replace("cs3=", "cs4=")
            msg = msg.replace("sourceServiceName=", "cs3=")
            msg = msg.replace("cs3Label=CO Support", "cs3Label=ServiceName")
            msg = msg.replace("cs4Label=VID", "cs4Label=Cookie Support")
            msg = msg.replace("cs1Label=Cap Support", "cs1Label=Captcha Support")
            msg = msg.replace("siteTag=", "cs97=")
            msg = msg.replace("siteid=", "flexNumber1=")
            msg = msg.replace("spt=", "dpt=")
            msg = msg.replace("cpt=", "spt=")
            msg = msg.replace("sip=", "dst=")
            msg = msg.replace("ref=", "requestContext=")
            msg = msg.replace("cs6=", "deviceProcessName=")
            msg = msg.replace("cs5=", "fname=")
            msg = msg.replace("qstr=", "cs5=")
            msg = msg.replace("ver=", "cs6=")
            msg += " flexString1Label=Customer"
            msg += " flexString2Label=ResponseCode"
            msg += " cs5Label=requestQuery(qstr)"
            msg += " cs6Label=TLS(ver)"
            msg += " cn1Label=EventId"
            msg += " cs97Label=siteTag"
            msg += " cs98Label=VID"
            msg += " cs99Label=Xff"
        return msg
