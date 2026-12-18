use crate::crypto::AllowedAlgorithms;

pub struct PartialNetworkPolicy {
    algorithms: Option<AllowedAlgorithms>,
}
