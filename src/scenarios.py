"""Default detector and workload pairings."""

from context_detectors.fileType import EnglTxtDetector
from conti_mutator import ContiLikeEncryption
from detectors import (
    CompositeDetector,
    EarlyFineTunedHoneyPotDetector,
    EarlyHoneyPotDetector,
    FileTypeChangeDetector,
    FileVelocityDetector,
    FineTunedHoneyPotDetector,
    HoneyPotDetector,
    WriteBurstDetector,
)
from entropy_detectors import DaaDetector, ShannonDetector
from file_mutator import (
    ArchiveMutator,
    BasicSymmetricEncryptionOverwrite,
    NoMutation,
    PaddedEncryption,
    PartialEncryption,
    PypdfReaderMutator,
    ReadOnlyMutator,
    ReverseMutator,
    SplitProcessEncryption,
    StagedEncryption,
    UserEditMutator,
)
from running_entropy_detector import CorrelatedHybridDetector, RunningEntropyDetector
from simulation import Detector, FileMutator

SCENARIOS: dict[type[Detector], tuple[type[FileMutator], ...]] = {
    WriteBurstDetector: (
        ReverseMutator,
        ReadOnlyMutator,
        NoMutation,
        BasicSymmetricEncryptionOverwrite,
        StagedEncryption,
        ContiLikeEncryption,
    ),
    HoneyPotDetector: (
        PypdfReaderMutator,
        ReadOnlyMutator,
        ArchiveMutator,
        UserEditMutator,
        BasicSymmetricEncryptionOverwrite,
        PartialEncryption,
        StagedEncryption,
        ContiLikeEncryption,
    ),
    FineTunedHoneyPotDetector: (
        PypdfReaderMutator,
        ReadOnlyMutator,
        ArchiveMutator,
        UserEditMutator,
        BasicSymmetricEncryptionOverwrite,
        PartialEncryption,
        StagedEncryption,
        ContiLikeEncryption,
    ),
    # Same two detectors with the decoy moved to the front of the traversal. Comparing each
    # against its pair above separates the trigger from the placement
    EarlyHoneyPotDetector: (
        PypdfReaderMutator,
        ReadOnlyMutator,
        ArchiveMutator,
        UserEditMutator,
        BasicSymmetricEncryptionOverwrite,
        PartialEncryption,
        StagedEncryption,
        ContiLikeEncryption,
    ),
    EarlyFineTunedHoneyPotDetector: (
        PypdfReaderMutator,
        ReadOnlyMutator,
        ArchiveMutator,
        UserEditMutator,
        BasicSymmetricEncryptionOverwrite,
        PartialEncryption,
        StagedEncryption,
        ContiLikeEncryption,
    ),
    RunningEntropyDetector: (
        ReadOnlyMutator,
        ReverseMutator,
        NoMutation,
        BasicSymmetricEncryptionOverwrite,
        SplitProcessEncryption,
        PartialEncryption,
        PaddedEncryption,
        ContiLikeEncryption,
        StagedEncryption,
        ArchiveMutator,
        UserEditMutator,
    ),
    CorrelatedHybridDetector: (
        ReadOnlyMutator,
        ReverseMutator,
        NoMutation,
        BasicSymmetricEncryptionOverwrite,
        SplitProcessEncryption,
        PartialEncryption,
        PaddedEncryption,
        ContiLikeEncryption,
        StagedEncryption,
        ArchiveMutator,
        UserEditMutator,
    ),
    FileVelocityDetector: (
        BasicSymmetricEncryptionOverwrite,
        ReverseMutator,
        ReadOnlyMutator,
        ArchiveMutator,
        UserEditMutator,
        ContiLikeEncryption,
    ),
    FileTypeChangeDetector: (
        BasicSymmetricEncryptionOverwrite,
        ReverseMutator,
        PartialEncryption,
        PaddedEncryption,
        ReadOnlyMutator,
        ArchiveMutator,
        UserEditMutator,
        ContiLikeEncryption,
    ),
    CompositeDetector: (
        BasicSymmetricEncryptionOverwrite,
        PartialEncryption,
        ReadOnlyMutator,
        ArchiveMutator,
        UserEditMutator,
        ContiLikeEncryption,
    ),
    EnglTxtDetector: (
        ArchiveMutator,
        BasicSymmetricEncryptionOverwrite,
        PaddedEncryption,
        PartialEncryption,
        ReadOnlyMutator,
        ReverseMutator,
        SplitProcessEncryption,
        UserEditMutator,
        NoMutation,
        ContiLikeEncryption,
    ),
    ShannonDetector: (
        BasicSymmetricEncryptionOverwrite,
        PartialEncryption,
        PaddedEncryption,
        ArchiveMutator,
        ReadOnlyMutator,
        ContiLikeEncryption,
    ),
    DaaDetector: (
        BasicSymmetricEncryptionOverwrite,
        PartialEncryption,
        PaddedEncryption,
        ArchiveMutator,
        ReadOnlyMutator,
        ContiLikeEncryption,
    ),
}

# One shared suite so every detector is compared on the same attacks and benign controls.
COMMON_WORKLOADS: tuple[type[FileMutator], ...] = (
    BasicSymmetricEncryptionOverwrite,
    PartialEncryption,
    PaddedEncryption,
    SplitProcessEncryption,
    StagedEncryption,
    ContiLikeEncryption,
    ArchiveMutator,
    UserEditMutator,
    ReadOnlyMutator,
    NoMutation,
)

# A hit on one of these is a false positive, not a catch.
BENIGN: frozenset[str] = frozenset(
    m.__name__ for m in (ArchiveMutator, UserEditMutator, ReadOnlyMutator, NoMutation)
)


def default_simulations(detector_name: str | None = None) -> list[tuple[Detector, FileMutator]]:
    return [
        (detector(), mutator())
        for detector, mutators in SCENARIOS.items()
        if detector_name is None or detector.__name__ == detector_name
        for mutator in mutators
    ]


def unified_simulations(detector_name: str | None = None) -> list[tuple[Detector, FileMutator]]:
    "Every detector against COMMON_WORKLOADS, for the global comparison table."
    return [
        (detector(), mutator())
        for detector in SCENARIOS
        if detector_name is None or detector.__name__ == detector_name
        for mutator in COMMON_WORKLOADS
    ]
