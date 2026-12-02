"""Zero-dependency URDF XML parser and industrial 6-DOF manipulator model (ADR-016).

Parses standard URDF `<robot>`, `<link>`, `<joint>`, `<limit>`, `<origin>`,
`<collision>` (`box`, `cylinder`, `sphere`), and `<inertial>` tags using the
Python standard library (`xml.etree.ElementTree`), providing typed kinematic
and geometric descriptors for 3D physics engines and ISO/TS 15066 safety filters.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
import xml.etree.ElementTree as ET


@dataclass(frozen=True)
class URDFGeometry:
    kind: str  # "box" | "cylinder" | "sphere"
    dims: tuple[float, ...]  # (x,y,z) for box, (radius,length) for cylinder, (radius,) for sphere

    def bounding_radius(self) -> float:
        if self.kind == "sphere":
            return self.dims[0]
        if self.kind == "cylinder":
            return math.hypot(self.dims[0], 0.5 * self.dims[1])
        if self.kind == "box":
            return 0.5 * math.sqrt(sum(d * d for d in self.dims))
        return 0.05


@dataclass(frozen=True)
class URDFLink:
    name: str
    mass_kg: float
    collision_geometry: URDFGeometry
    collision_origin_xyz: tuple[float, float, float]


@dataclass(frozen=True)
class URDFJoint:
    name: str
    joint_type: str  # "revolute" | "continuous" | "prismatic" | "fixed"
    parent_link: str
    child_link: str
    origin_xyz: tuple[float, float, float]
    origin_rpy: tuple[float, float, float]
    axis: tuple[float, float, float]
    lower_limit: float
    upper_limit: float
    effort_limit_nm: float
    velocity_limit_rad_s: float


@dataclass(frozen=True)
class URDFModel:
    name: str
    links: tuple[URDFLink, ...]
    joints: tuple[URDFJoint, ...]

    @property
    def actuated_joints(self) -> tuple[URDFJoint, ...]:
        return tuple(j for j in self.joints if j.joint_type in ("revolute", "continuous", "prismatic"))

    @property
    def dof(self) -> int:
        return len(self.actuated_joints)

    def link_by_name(self, name: str) -> URDFLink:
        for link in self.links:
            if link.name == name:
                return link
        raise KeyError(f"URDF link not found: {name}")

    def total_mass_kg(self) -> float:
        return round(sum(link.mass_kg for link in self.links), 6)


def _parse_vec3(raw: str | None, default: tuple[float, float, float] = (0.0, 0.0, 0.0)) -> tuple[float, float, float]:
    if not raw:
        return default
    parts = [float(p) for p in raw.strip().split()]
    if len(parts) != 3:
        raise ValueError(f"Expected 3 floats in URDF attribute, got: {raw!r}")
    return (parts[0], parts[1], parts[2])


def parse_urdf_xml(xml_text: str) -> URDFModel:
    """Parse a URDF XML string into a validated immutable `URDFModel`."""
    root = ET.fromstring(xml_text)
    if root.tag != "robot":
        raise ValueError(f"Expected root tag <robot>, got <{root.tag}>")
    robot_name = root.attrib.get("name", "unnamed_robot").strip()
    if not robot_name:
        raise ValueError("URDF <robot> requires non-empty name attribute")

    links: list[URDFLink] = []
    link_names: set[str] = set()
    for link_el in root.findall("link"):
        lname = link_el.attrib["name"].strip()
        if lname in link_names:
            raise ValueError(f"Duplicate URDF link name: {lname}")
        link_names.add(lname)

        mass_kg = 1.0
        inertial_el = link_el.find("inertial")
        if inertial_el is not None:
            mass_el = inertial_el.find("mass")
            if mass_el is not None and "value" in mass_el.attrib:
                mass_kg = float(mass_el.attrib["value"])
                if mass_kg < 0.0:
                    raise ValueError(f"Negative mass on link {lname}: {mass_kg}")

        geom = URDFGeometry(kind="sphere", dims=(0.05,))
        origin_xyz = (0.0, 0.0, 0.0)
        coll_el = link_el.find("collision")
        if coll_el is not None:
            orig_el = coll_el.find("origin")
            if orig_el is not None:
                origin_xyz = _parse_vec3(orig_el.attrib.get("xyz"))
            geom_el = coll_el.find("geometry")
            if geom_el is not None:
                box_el = geom_el.find("box")
                cyl_el = geom_el.find("cylinder")
                sph_el = geom_el.find("sphere")
                if box_el is not None:
                    geom = URDFGeometry(kind="box", dims=_parse_vec3(box_el.attrib.get("size"), (0.1, 0.1, 0.1)))
                elif cyl_el is not None:
                    geom = URDFGeometry(
                        kind="cylinder",
                        dims=(float(cyl_el.attrib["radius"]), float(cyl_el.attrib["length"])),
                    )
                elif sph_el is not None:
                    geom = URDFGeometry(kind="sphere", dims=(float(sph_el.attrib["radius"]),))

        links.append(
            URDFLink(
                name=lname,
                mass_kg=mass_kg,
                collision_geometry=geom,
                collision_origin_xyz=origin_xyz,
            )
        )

    joints: list[URDFJoint] = []
    for joint_el in root.findall("joint"):
        jname = joint_el.attrib["name"].strip()
        jtype = joint_el.attrib.get("type", "fixed").strip()
        parent_el = joint_el.find("parent")
        child_el = joint_el.find("child")
        if parent_el is None or child_el is None:
            raise ValueError(f"Joint {jname} missing <parent> or <child>")
        parent = parent_el.attrib["link"].strip()
        child = child_el.attrib["link"].strip()
        if parent not in link_names or child not in link_names:
            raise ValueError(f"Joint {jname} references unknown link ({parent} -> {child})")

        orig_el = joint_el.find("origin")
        origin_xyz = _parse_vec3(orig_el.attrib.get("xyz") if orig_el is not None else None)
        origin_rpy = _parse_vec3(orig_el.attrib.get("rpy") if orig_el is not None else None)

        axis_el = joint_el.find("axis")
        axis = _parse_vec3(axis_el.attrib.get("xyz") if axis_el is not None else None, (0.0, 0.0, 1.0))

        lim_el = joint_el.find("limit")
        lower = float(lim_el.attrib.get("lower", "-3.14159265")) if lim_el is not None else -math.pi
        upper = float(lim_el.attrib.get("upper", "3.14159265")) if lim_el is not None else math.pi
        effort = float(lim_el.attrib.get("effort", "120.0")) if lim_el is not None else 120.0
        vel = float(lim_el.attrib.get("velocity", "2.0")) if lim_el is not None else 2.0
        if lower > upper:
            raise ValueError(f"Joint {jname} has lower > upper ({lower} > {upper})")

        joints.append(
            URDFJoint(
                name=jname,
                joint_type=jtype,
                parent_link=parent,
                child_link=child,
                origin_xyz=origin_xyz,
                origin_rpy=origin_rpy,
                axis=axis,
                lower_limit=lower,
                upper_limit=upper,
                effort_limit_nm=effort,
                velocity_limit_rad_s=vel,
            )
        )

    return URDFModel(name=robot_name, links=tuple(links), joints=tuple(joints))


def load_urdf_file(path: Path) -> URDFModel:
    """Load and parse a URDF file from disk."""
    return parse_urdf_xml(path.read_text(encoding="utf-8"))


INDUSTRIAL_6DOF_URDF_XML = """<?xml version="1.0"?>
<robot name="gpai_industrial_6dof_cobot">
  <link name="base_link">
    <inertial><mass value="6.5"/></inertial>
    <collision><origin xyz="0 0 0.08"/><geometry><cylinder radius="0.09" length="0.16"/></geometry></collision>
  </link>
  <link name="shoulder_link">
    <inertial><mass value="3.8"/></inertial>
    <collision><origin xyz="0 0 0.10"/><geometry><cylinder radius="0.065" length="0.20"/></geometry></collision>
  </link>
  <link name="upper_arm_link">
    <inertial><mass value="3.4"/></inertial>
    <collision><origin xyz="0.20 0 0"/><geometry><cylinder radius="0.055" length="0.40"/></geometry></collision>
  </link>
  <link name="forearm_link">
    <inertial><mass value="2.3"/></inertial>
    <collision><origin xyz="0.18 0 0"/><geometry><cylinder radius="0.048" length="0.36"/></geometry></collision>
  </link>
  <link name="wrist_1_link">
    <inertial><mass value="1.2"/></inertial>
    <collision><origin xyz="0 0 0.05"/><geometry><cylinder radius="0.042" length="0.11"/></geometry></collision>
  </link>
  <link name="wrist_2_link">
    <inertial><mass value="1.1"/></inertial>
    <collision><origin xyz="0 0 0.05"/><geometry><cylinder radius="0.040" length="0.10"/></geometry></collision>
  </link>
  <link name="tool_flange_link">
    <inertial><mass value="0.9"/></inertial>
    <collision><origin xyz="0 0 0.04"/><geometry><sphere radius="0.055"/></geometry></collision>
  </link>

  <joint name="joint_1_base" type="revolute">
    <parent link="base_link"/><child link="shoulder_link"/>
    <origin xyz="0 0 0.16" rpy="0 0 0"/><axis xyz="0 0 1"/>
    <limit lower="-3.14159" upper="3.14159" effort="150.0" velocity="2.2"/>
  </joint>
  <joint name="joint_2_shoulder" type="revolute">
    <parent link="shoulder_link"/><child link="upper_arm_link"/>
    <origin xyz="0 0 0.12" rpy="0 0 0"/><axis xyz="0 1 0"/>
    <limit lower="-2.35619" upper="2.35619" effort="150.0" velocity="2.0"/>
  </joint>
  <joint name="joint_3_elbow" type="revolute">
    <parent link="upper_arm_link"/><child link="forearm_link"/>
    <origin xyz="0.40 0 0" rpy="0 0 0"/><axis xyz="0 1 0"/>
    <limit lower="-2.61799" upper="2.61799" effort="120.0" velocity="2.4"/>
  </joint>
  <joint name="joint_4_wrist1" type="revolute">
    <parent link="forearm_link"/><child link="wrist_1_link"/>
    <origin xyz="0.36 0 0" rpy="0 0 0"/><axis xyz="1 0 0"/>
    <limit lower="-3.14159" upper="3.14159" effort="60.0" velocity="3.0"/>
  </joint>
  <joint name="joint_5_wrist2" type="revolute">
    <parent link="wrist_1_link"/><child link="wrist_2_link"/>
    <origin xyz="0 0 0.11" rpy="0 0 0"/><axis xyz="0 1 0"/>
    <limit lower="-2.79253" upper="2.79253" effort="60.0" velocity="3.0"/>
  </joint>
  <joint name="joint_6_wrist3" type="revolute">
    <parent link="wrist_2_link"/><child link="tool_flange_link"/>
    <origin xyz="0 0 0.10" rpy="0 0 0"/><axis xyz="0 0 1"/>
    <limit lower="-3.14159" upper="3.14159" effort="40.0" velocity="3.5"/>
  </joint>
</robot>
"""


def default_industrial_6dof_urdf() -> URDFModel:
    """Return the built-in 6-DOF collaborative robot URDF model."""
    return parse_urdf_xml(INDUSTRIAL_6DOF_URDF_XML)
