"""Stream 33 (robo-kinematics-ik): DH forward kinematics, Jacobian, manipulability, and DLS IK."""

from gpai.robotics.streams.kinematics_ik.solver import (
    DHJoint,
    IKResult,
    JacobianMode,
    JointType,
    Matrix3x3,
    Matrix4x4,
    Pose,
    compute_jacobian,
    dls_step,
    forward_kinematics,
    manipulability,
    planar_3dof_arm,
    rotation_error,
    singularity_scale,
    solve_ik_dls,
    spatial_6dof_arm,
)

__all__ = [
    "DHJoint",
    "IKResult",
    "JacobianMode",
    "JointType",
    "Matrix3x3",
    "Matrix4x4",
    "Pose",
    "compute_jacobian",
    "dls_step",
    "forward_kinematics",
    "manipulability",
    "planar_3dof_arm",
    "rotation_error",
    "singularity_scale",
    "solve_ik_dls",
    "spatial_6dof_arm",
]
