import json
import logging

from app.objects.secondclass.c_fact import Fact
from app.objects.secondclass.c_relationship import Relationship
from app.utility.base_parser import BaseParser


class Parser(BaseParser):
    def parse(self, blob):
        log = logging.getLogger("parsing_svc")
        try:
            result = json.loads(blob)["results"][0]
            host = result["host"]
            user = result["login"]
            password = result["password"]
            if not all(isinstance(value, str) and value for value in (host, user, password)):
                raise ValueError("Invalid host or credentials")
        except (json.JSONDecodeError, KeyError, IndexError, TypeError, ValueError) as exc:
            log.warning("Hydra parser could not read a verified result: %s", exc)
            return []

        relationships = []
        for mapper in self.mappers:
            if not mapper.source or not mapper.edge or not mapper.target:
                log.warning("Hydra parser requires source, edge, and target fact mappings")
                continue
            username = Fact(mapper.source, user)
            relationships.append(Relationship(source=Fact("target.ssh.host", host),
                                              edge="has_user", target=username))
            relationships.append(Relationship(source=username, edge=mapper.edge,
                                              target=Fact(mapper.target, password)))
        return relationships
