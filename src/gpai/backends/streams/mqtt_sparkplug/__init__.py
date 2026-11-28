"""Industrial MQTT Sparkplug-B telemetry and fail-closed command adapter."""

from gpai.backends.streams.mqtt_sparkplug.sparkplug import (
    SPARKPLUG_NAMESPACE,
    LeaseRevocationEvent,
    SparkplugAdapter,
    SparkplugBroker,
    SparkplugDeviceState,
    SparkplugError,
    SparkplugMessage,
    SparkplugMessageType,
    SparkplugNodeState,
    SparkplugOfflineError,
    SparkplugSequenceError,
    SparkplugTopic,
    SparkplugTopicError,
    mqtt_topic_matches,
)

__all__ = [
    "SPARKPLUG_NAMESPACE",
    "LeaseRevocationEvent",
    "SparkplugAdapter",
    "SparkplugBroker",
    "SparkplugDeviceState",
    "SparkplugError",
    "SparkplugMessage",
    "SparkplugMessageType",
    "SparkplugNodeState",
    "SparkplugOfflineError",
    "SparkplugSequenceError",
    "SparkplugTopic",
    "SparkplugTopicError",
    "mqtt_topic_matches",
]
