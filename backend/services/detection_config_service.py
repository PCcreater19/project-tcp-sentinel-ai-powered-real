"""Read, save, and apply detector configuration."""

from sqlalchemy.orm import Session

from backend.schemas.detection_config import DetectionConfig
from database.models import SystemConfiguration
from detection.burst_detector import (
    BurstDetectorConfig,
    ConnectionBurstDetector,
)
from detection.pipeline import DetectionPipeline
from detection.port_scan_detector import PortScanConfig, PortScanDetector
from detection.repeated_connection_detector import (
    RepeatedConnectionConfig,
    RepeatedConnectionDetector,
)
from detection.syn_detector import SynDetectorConfig, SynRateDetector


CONFIG_KEY = "detection.thresholds"


def get_detection_config(session: Session) -> DetectionConfig:
    """Return the saved thresholds or the defaults."""
    record = session.get(SystemConfiguration, CONFIG_KEY)
    if record is None:
        return DetectionConfig()
    return DetectionConfig.model_validate(record.value)


def save_detection_config(
    session: Session,
    config: DetectionConfig,
) -> DetectionConfig:
    """Save validated thresholds in the configuration table."""
    record = session.get(SystemConfiguration, CONFIG_KEY)
    value = config.model_dump(mode="json")

    if record is None:
        record = SystemConfiguration(key=CONFIG_KEY, value=value)
        session.add(record)
    else:
        record.value = value

    session.flush()
    return config


def build_detection_pipeline(config: DetectionConfig) -> DetectionPipeline:
    """Build detectors using the supplied thresholds."""
    return DetectionPipeline(
        detectors=(
            PortScanDetector(
                PortScanConfig(
                    min_unique_destination_ports=(
                        config.port_scan_min_unique_destination_ports
                    ),
                    min_syn_attempts=config.port_scan_min_syn_attempts,
                    cooldown_seconds=config.port_scan_cooldown_seconds,
                )
            ),
            SynRateDetector(
                SynDetectorConfig(
                    min_syn_attempts=config.syn_min_attempts,
                    min_syn_rate_per_second=config.syn_min_rate_per_second,
                    cooldown_seconds=config.syn_cooldown_seconds,
                )
            ),
            ConnectionBurstDetector(
                BurstDetectorConfig(
                    min_peak_packets_per_second=(
                        config.burst_min_peak_packets_per_second
                    ),
                    min_peak_syn_per_second=(
                        config.burst_min_peak_syn_per_second
                    ),
                    cooldown_seconds=config.burst_cooldown_seconds,
                )
            ),
            RepeatedConnectionDetector(
                RepeatedConnectionConfig(
                    min_syn_attempts_to_port=(
                        config.repeated_min_syn_attempts_to_port
                    ),
                    cooldown_seconds=config.repeated_cooldown_seconds,
                )
            ),
        )
    )