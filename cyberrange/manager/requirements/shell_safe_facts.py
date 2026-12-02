import logging

from plugins.stockpile.app.requirements.base_requirement import BaseRequirement


class Requirement(BaseRequirement):
    async def enforce(self, link, operation):
        trait = self.enforcements["source"]
        for fact in link.used:
            if fact.trait == trait:
                value = fact.value
                valid = (isinstance(value, str) and bool(value) and value == value.strip()
                         and all("!" <= char <= "~" or char == " " for char in value)
                         and not any(char in value for char in ";()"))
                if not valid:
                    logging.getLogger(__name__).warning("Unsafe or unsupported value for SSH fact %s", trait)
                return valid
        logging.getLogger(__name__).warning("Missing SSH fact %s", trait)
        return False
