import math
from typing import Any, Dict, List
from sqlalchemy.orm import Session
from app.models.investigation import Investigation, InvestigationRelationship, MITRETechniqueMapping
from app.models.scan import Indicator, IntelligenceSource, Scan


def attach_scan_evidence_to_investigation(
    db: Session,
    investigation: Investigation,
    scan: Scan,
) -> int:
    """
    Extract ONLY directly observed and intelligence-source relationships from a Scan
    and attach them to an Investigation. Never fabricates unverified links.
    """
    added = 0
    inv_key = f"investigation:{investigation.id}"
    scan_key = f"scan:{scan.id}"
    target_type = scan.scan_type  # url, ip, file
    target_key = f"{target_type}:{scan.id}"
    target_label = scan.input_value[:80]

    # Case -> Target Scan (directly observed)
    db.add(
        InvestigationRelationship(
            investigation_id=investigation.id,
            source_node_key=inv_key,
            source_node_label=investigation.title[:60],
            source_node_type="investigation",
            target_node_key=target_key,
            target_node_label=target_label,
            target_node_type=target_type,
            relationship_type="investigates_target",
            relationship_category="directly_observed",
            evidence_description=f"Analyst attached {scan.scan_type.upper()} scan #{scan.id} to investigation '{investigation.title}'.",
        )
    )
    added += 1

    # Extract domain entity if URL scan has hostname
    details = scan.result.get("detector_details", {})
    if scan.scan_type == "url" and details.get("hostname"):
        dom_key = f"domain:{details['hostname']}"
        db.add(
            InvestigationRelationship(
                investigation_id=investigation.id,
                source_node_key=target_key,
                source_node_label=target_label,
                source_node_type="url",
                target_node_key=dom_key,
                target_node_label=details["hostname"],
                target_node_type="domain",
                relationship_type="resolves_hostname",
                relationship_category="directly_observed",
                evidence_description=f"Parsed hostname '{details['hostname']}' directly from submitted URL.",
            )
        )
        added += 1

    # Observed indicators
    indicators = db.query(Indicator).filter(Indicator.scan_id == scan.id).all()
    for ind in indicators:
        if ind.score_contribution <= 0:
            continue
        ind_key = f"indicator:{ind.id}"
        cat = (
            "intelligence_source"
            if ind.evidence_quality == "verified_intelligence"
            else "directly_observed"
        )
        db.add(
            InvestigationRelationship(
                investigation_id=investigation.id,
                source_indicator_id=ind.id,
                source_node_key=target_key,
                source_node_label=target_label,
                source_node_type=target_type,
                target_node_key=ind_key,
                target_node_label=f"{ind.indicator_type} (+{ind.score_contribution})",
                target_node_type="indicator",
                relationship_type="exhibits_indicator",
                relationship_category=cat,
                evidence_description=ind.explanation,
            )
        )
        added += 1

    # Intelligence sources that returned verified data
    sources = db.query(IntelligenceSource).filter(IntelligenceSource.scan_id == scan.id).all()
    for src in sources:
        if src.verification_status == "verified":
            src_key = f"intel:{src.provider}"
            db.add(
                InvestigationRelationship(
                    investigation_id=investigation.id,
                    source_node_key=src_key,
                    source_node_label=src.provider,
                    source_node_type="intelligence_source",
                    target_node_key=target_key,
                    target_node_label=target_label,
                    target_node_type=target_type,
                    relationship_type=f"verified_lookup ({src.status})",
                    relationship_category="intelligence_source",
                    evidence_description=f"{src.provider} returned status '{src.status}' at {src.lookup_timestamp.isoformat()}.",
                )
            )
            added += 1

    # Evidence-supported MITRE techniques
    mitre_rows = db.query(MITRETechniqueMapping).filter(MITRETechniqueMapping.scan_id == scan.id).all()
    for m in mitre_rows:
        m_key = f"mitre:{m.technique_id}"
        db.add(
            InvestigationRelationship(
                investigation_id=investigation.id,
                source_node_key=target_key,
                source_node_label=target_label,
                source_node_type=target_type,
                target_node_key=m_key,
                target_node_label=f"{m.technique_id}: {m.technique_name}",
                target_node_type="mitre_technique",
                relationship_type="maps_to_technique",
                relationship_category="inferred",
                evidence_description=m.evidence_description,
            )
        )
        added += 1

    return added


def build_graph_payload(relationships: List[InvestigationRelationship]) -> Dict[str, Any]:
    nodes_map: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []

    for rel in relationships:
        if rel.source_node_key not in nodes_map:
            nodes_map[rel.source_node_key] = {
                "id": rel.source_node_key,
                "label": rel.source_node_label,
                "type": rel.source_node_type,
            }
        if rel.target_node_key not in nodes_map:
            nodes_map[rel.target_node_key] = {
                "id": rel.target_node_key,
                "label": rel.target_node_label,
                "type": rel.target_node_type,
            }
        edges.append({
            "id": rel.id,
            "source": rel.source_node_key,
            "target": rel.target_node_key,
            "relationship_type": rel.relationship_type,
            "relationship_category": rel.relationship_category,
            "evidence_description": rel.evidence_description,
        })

    # Compute deterministic radial/layered layout coordinates for clean visualization
    nodes = list(nodes_map.values())
    cx, cy = 420, 260
    center_nodes = [n for n in nodes if n["type"] == "investigation"]
    primary_nodes = [n for n in nodes if n["type"] in ("url", "ip", "file", "domain")]
    outer_nodes = [n for n in nodes if n not in center_nodes and n not in primary_nodes]

    for i, node in enumerate(center_nodes):
        node["x"] = cx
        node["y"] = cy + i * 60

    for i, node in enumerate(primary_nodes):
        angle = (2 * math.pi * i) / max(1, len(primary_nodes))
        node["x"] = round(cx + 145 * math.cos(angle), 1)
        node["y"] = round(cy + 110 * math.sin(angle), 1)

    for i, node in enumerate(outer_nodes):
        angle = (2 * math.pi * i) / max(1, len(outer_nodes)) + 0.35
        node["x"] = round(cx + 280 * math.cos(angle), 1)
        node["y"] = round(cy + 195 * math.sin(angle), 1)

    return {
        "nodes": nodes,
        "edges": edges,
        "counts": {
            "nodes": len(nodes),
            "edges": len(edges),
            "directly_observed": sum(1 for e in edges if e["relationship_category"] == "directly_observed"),
            "intelligence_source": sum(1 for e in edges if e["relationship_category"] == "intelligence_source"),
            "inferred": sum(1 for e in edges if e["relationship_category"] == "inferred"),
        },
    }
