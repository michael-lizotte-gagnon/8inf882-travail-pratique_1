FROM wazuh/wazuh-manager:4.12.0

# This range uses the manager's local alert files, not Filebeat or an indexer.
RUN rm -r /etc/services.d/filebeat
