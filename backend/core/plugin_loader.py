import importlib
import pkgutil

from analyzers.base import BaseAnalyzer, ScanPhase


class PluginLoader:
    """بارگذاری خودکار تمام تحلیلگرهای موجود در پکیج analyzers"""

    def __init__(self) -> None:
        self.analyzers: dict[str, BaseAnalyzer] = {}

    def discover_analyzers(self, package_name: str = "analyzers") -> None:
        """
        تمام ماژول‌های داخل پکیج analyzers را جستجو کرده
        و نمونه‌های BaseAnalyzer را ثبت می‌کند.
        """
        package = importlib.import_module(package_name)

        for _importer, modname, ispkg in pkgutil.walk_packages(
            package.__path__, prefix=f"{package_name}."
        ):
            if ispkg:
                continue

            try:
                module = importlib.import_module(modname)
            except ImportError:
                continue

            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (
                    isinstance(attr, type)
                    and issubclass(attr, BaseAnalyzer)
                    and attr is not BaseAnalyzer
                ):
                    instance = attr()
                    if instance.name:
                        self.analyzers[instance.name] = instance

    def get_analyzers_by_phase(self, phase: str | ScanPhase) -> list[BaseAnalyzer]:
        phase_val = phase.value if isinstance(phase, ScanPhase) else phase
        return [
            a
            for a in self.analyzers.values()
            if a.phase.value == phase_val and a.enabled
        ]

    def get_analyzer(self, name: str) -> BaseAnalyzer | None:
        return self.analyzers.get(name)

    def get_all_analyzers(self) -> list[BaseAnalyzer]:
        return list(self.analyzers.values())

    def summary(self) -> dict:
        result: dict[str, list[str]] = {}
        for phase in ScanPhase:
            analyzers = self.get_analyzers_by_phase(phase)
            result[phase.value] = [a.name for a in analyzers]
        return result
